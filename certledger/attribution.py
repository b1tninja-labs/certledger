"""Who issued a logged entry, proved by a signature rather than read off an unsigned chain.

`cl.attribution`. `EntryRecord.issuer` for an x509 entry is SHA-256 over the SPKI of `chain[0]`, and the chain is
`extra_data`, which the tree does not hash, so the record says `issuer_authenticated=False` and nothing checks
that the named key signed anything. For a precert entry the leaf's `issuer_key_hash` is authenticated by the tree,
but nothing checks that it names the CA the stored chain says signed the precertificate. This module closes both:
`attribute` names an issuer only when signatures over stored octets (trust model I3) and the leaf agree.

What the documents require, read through primarysource:

- **The chain head certifies the entry.** RFC6962§3.1¶15: in `certificate_chain` "The first certificate MUST
  certify the end-entity certificate." RFC6962§3.1¶17 says the same of `precertificate_chain` ("MUST certify the
  first certificate", which erratum 4204, Reported, corrects to "the Precertificate"). RFC9162§5.6¶6: "If the
  submission does not certify itself, then the first element of chain MUST be present and MUST certify the
  submission." The check is `pkix.validity.check_signature_with_spki` over the entry's stored TBSCertificate
  octets under the stored SPKI of `chain[0]`.
- **Every further link certifies the one before it.** RFC6962§3.1¶15 and ¶17: "Each following certificate MUST
  directly certify the one preceding it." Each link `chain[i+1]` -> `chain[i]` is checked the same way and
  reported in `Attribution.chain_links`, apart from the verdict: the entry's attribution rests on `chain[0]`
  alone, and a broken link deeper in the chain is a separate finding (RFC9162§11.3¶1 "failing to present a chain
  containing the certifier") carrying its index. Erratum 4204 on ¶17 is Reported, not Verified, and nothing here
  relies on it.
- **A Precertificate Signing Certificate is a CA, carries EKU 1.3.6.1.4.1.11129.2.4.4, and "MUST be directly
  certified by the (root or intermediate) CA certificate that will ultimately sign the end-entity
  TBSCertificate"** (RFC6962§3.1¶2). That CA is `chain[1]`. RFC9162 has no such certificate (RFC9162§1.3¶2
  lists its removal), so a PSC is a v1 construct and is read only from v1 chains, which is all `entries.py`
  stores today. A PSC exists to sign precertificates, so a PSC at the head of an *x509* entry is
  `Finding.PSC_HEADS_X509_ENTRY`: the key that signed a final certificate is one RFC6962§3.1¶2 sets apart for
  precertificates.
- **`issuer_key_hash` names the final issuer.** RFC6962§3.2¶8: it is "the SHA-256 hash of the certificate
  issuer's public key ... needed to bind the issuer to the final certificate"; RFC9162§4.7¶4 the same of "the CA
  that issued the certificate or precertificate". So it must equal the SPKI hash of `chain[0]`, or of `chain[1]`
  when `chain[0]` is a PSC.

Why a signature makes the unsigned chain usable: the chain's bytes are not committed to by the log, but a key
that verifies a signature over the tree-authenticated certificate is the key that signed it, whoever handed us the
chain. The stored precertificate is also unsigned `extra_data`, so for a precert the signature proves the chain
head signed *that* precertificate; the `issuer_key_hash` comparison is what ties the result back to the leaf.

**Findings are data.** A chain that does not certify its entry is "failing to present a chain containing the
certifier of a logged certificate", which RFC9162§11.3¶1 lists among a log's misbehaviours, so `attribute`
returns it as a `Finding` and never raises. **Unverifiable is not refuted:** an unsupported algorithm, a key or
hash the signature policy declines, or a certificate no reader can frame makes the result `UNKNOWN`, which says
nothing about who signed (the record's rule for any unread fact).
"""

from __future__ import annotations

import enum
import hashlib
from dataclasses import dataclass
from typing import Literal

import sigwire.verify
from asn1core import Asn1Error, Certificate, decode, parse_certificate
from asn1core.extensions import parse_extended_key_usage
from ctspy import entry as ctentry
from ctspy.errors import CtspyError
from pkix.chain import may_issue
from pkix.errors import (
    MalformedAlgorithm,
    MalformedCertificate,
    SignatureInvalid,
    SignaturePolicyRefused,
    SignatureUnsupported,
)
from pkix.validity import check_signature_with_spki, check_signed_data

from .entries import EntryRecord

__all__ = [
    "PRECERT_SIGNING_EKU",
    "Attribution",
    "ChainLink",
    "Finding",
    "LinkStatus",
    "Proof",
    "Verdict",
    "attribute",
    "attribute_bytes",
]

#: RFC6962§3.1¶2: "Extended Key Usage: Certificate Transparency, OID 1.3.6.1.4.1.11129.2.4.4".
PRECERT_SIGNING_EKU = (1, 3, 6, 1, 4, 1, 11129, 2, 4, 4)
_EXTENDED_KEY_USAGE = "2.5.29.37"


class Verdict(enum.StrEnum):
    #: Every check the entry type requires verified; `Attribution.issuer_spki_sha256` is the issuer.
    ATTRIBUTED = "attributed"
    #: A check ran and failed: the stored chain or the leaf contradicts the claimed issuer.
    REFUTED = "refuted"
    #: A check could not run. Says nothing either way.
    UNKNOWN = "unknown"


class Proof(enum.StrEnum):
    #: The chain head's stored SPKI verified the entry's signature over its stored TBSCertificate octets.
    SIGNATURE = "signature"
    #: The final CA's stored SPKI verified the Precertificate Signing Certificate (RFC6962§3.1¶2).
    PSC_CERTIFIED = "psc-certified"
    #: The leaf's `issuer_key_hash` equals the SPKI hash of the CA the signatures name (RFC6962§3.2¶8).
    ISSUER_KEY_HASH = "issuer-key-hash"


class Finding(enum.StrEnum):
    #: `chain[0]`'s key does not verify the entry's signature (RFC6962§3.1¶15, ¶17; RFC9162§5.6¶6).
    CHAIN_HEAD_DID_NOT_SIGN = "chain-head-did-not-sign"
    #: The chain is empty and the entry does not certify itself (RFC9162§5.6¶6, RFC9162§11.3¶1).
    CHAIN_MISSING = "chain-missing"
    #: `chain[0]` carries the PSC EKU but is not a CA (RFC6962§3.1¶2 requires "CA:true").
    PSC_NOT_CA = "psc-not-ca"
    #: `chain[0]` is used as a PSC - the leaf names `chain[1]` as issuer - without the EKU RFC6962§3.1¶2 requires.
    PSC_WITHOUT_EKU = "psc-without-eku"
    #: The PSC is not directly certified by the final CA, or no final CA follows it (RFC6962§3.1¶2).
    PSC_NOT_CERTIFIED = "psc-not-certified"
    #: The leaf's `issuer_key_hash` is not the SPKI hash of the CA the chain shows (RFC6962§3.2¶8, RFC9162§4.7¶4).
    ISSUER_KEY_HASH_MISMATCH = "issuer-key-hash-mismatch"
    #: An x509 entry's `chain[0]` carries the PSC EKU; a PSC signs only precertificates (RFC6962§3.1¶2).
    PSC_HEADS_X509_ENTRY = "psc-heads-x509-entry"
    #: `chain[i+1]`'s key does not verify `chain[i]` (RFC6962§3.1¶15, ¶17; RFC9162§11.3¶1). Reported per link in
    #: `Attribution.chain_links`, never in `Attribution.findings`, so it does not decide the verdict.
    CHAIN_LINK_BROKEN = "chain-link-broken"


class LinkStatus(enum.StrEnum):
    #: `chain[index+1]`'s stored SPKI verified `chain[index]`'s signature over its stored TBS octets.
    VERIFIED = "verified"
    #: The check ran and failed: `Finding.CHAIN_LINK_BROKEN`.
    BROKEN = "broken"
    #: The check could not run (unframeable certificate, unsupported algorithm, policy refusal). Not a refutation.
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class ChainLink:
    """One link of the stored chain: does `chain[index + 1]` certify `chain[index]` (RFC6962§3.1¶15, ¶17)?"""

    index: int
    status: LinkStatus
    reason: str

    @property
    def finding(self) -> Finding | None:
        return Finding.CHAIN_LINK_BROKEN if self.status is LinkStatus.BROKEN else None


@dataclass(frozen=True, slots=True)
class Attribution:
    """The issuer one entry can be attributed to, and which proofs or findings say so.

    `issuer_spki_sha256` is set only for `ATTRIBUTED`. `claimed_issuer` is what the entry asserted before any
    check: the leaf's `issuer_key_hash` for a precert, the SPKI hash of `chain[0]` for an x509 entry, or None
    when neither could be read. `reasons` carries one line per finding and per check that could not run.
    `chain_links` holds one `ChainLink` per adjacent pair of the stored chain; it never changes `verdict`.
    """

    verdict: Verdict
    entry_type: str
    issuer_spki_sha256: bytes | None
    claimed_issuer: bytes | None
    proofs: frozenset[Proof]
    findings: tuple[Finding, ...]
    reasons: tuple[str, ...]
    chain_links: tuple[ChainLink, ...] = ()

    @property
    def link_findings(self) -> tuple[tuple[int, Finding], ...]:
        """`(index, Finding.CHAIN_LINK_BROKEN)` for every link whose check ran and failed."""
        return tuple(
            (link.index, link.finding) for link in self.chain_links if link.finding is not None
        )

    def summary(self) -> str:
        issuer = (self.issuer_spki_sha256 or self.claimed_issuer or b"").hex()[:16] or "none"
        parts = [f"{self.entry_type} {self.verdict} issuer={issuer}"]
        if self.proofs:
            parts.append("proofs=" + ",".join(sorted(self.proofs)))
        if self.findings:
            parts.append("findings=" + ",".join(self.findings))
        if self.reasons:
            parts.append("; ".join(self.reasons))
        broken = self.link_findings
        if broken:
            parts.append("broken-links=" + ",".join(str(index) for index, _ in broken))
        return " ".join(parts)


type _Check = Literal["verified", "invalid", "unknown"]


class _Builder:
    """Accumulates proofs, findings and unknowns, then derives the verdict from them and nothing else."""

    def __init__(self, entry_type: str, claimed: bytes | None) -> None:
        self.entry_type = entry_type
        self.claimed = claimed
        self.proofs: set[Proof] = set()
        self.findings: list[Finding] = []
        self.reasons: list[str] = []
        self.unknown = False

    def finding(self, finding: Finding, reason: str) -> None:
        self.findings.append(finding)
        self.reasons.append(f"{finding}: {reason}")

    def cannot(self, reason: str) -> None:
        self.unknown = True
        self.reasons.append(f"unknown: {reason}")

    def done(self, issuer: bytes | None, links: tuple[ChainLink, ...] = ()) -> Attribution:
        if self.findings:
            verdict = Verdict.REFUTED
        elif self.unknown or issuer is None:
            verdict = Verdict.UNKNOWN
        else:
            verdict = Verdict.ATTRIBUTED
        return Attribution(
            verdict=verdict,
            entry_type=self.entry_type,
            issuer_spki_sha256=issuer if verdict is Verdict.ATTRIBUTED else None,
            claimed_issuer=self.claimed,
            proofs=frozenset(self.proofs),
            findings=tuple(self.findings),
            reasons=tuple(self.reasons),
            chain_links=links,
        )


def attribute(
    record: EntryRecord,
    extra_data: bytes,
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> Attribution:
    """Attribute one stored entry: its leaf (`record.leaf`) and the `extra_data` the log served beside it.

    `EntryRecord` keeps the leaf octets but not the chain, so the chain comes from the same `extra_data` the record
    was built from. `policy` is the `sigwire.verify.Policy` for every signature check; what it declines (SHA-1 and
    RSA under 2048 bits by default) is UNKNOWN, never a refutation.
    """
    return attribute_bytes(record.leaf, extra_data, policy=policy)


def attribute_bytes(
    leaf_input: bytes,
    extra_data: bytes,
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> Attribution:
    """`attribute` over the two fields a log served, for callers that hold bytes and no record."""
    try:
        leaf = ctentry.MerkleTreeLeaf.parse(leaf_input)
        stored = ctentry.parse_extra_data(leaf, extra_data)
    except CtspyError as failure:
        builder = _Builder("opaque", None)
        builder.cannot(f"entry could not be read: {type(failure).__name__}: {failure}")
        return builder.done(None)

    signed = leaf.entry.entry
    entry = _read(stored.certificate)
    chain = tuple(_read(certificate) for certificate in stored.chain)
    links = _chain_links(chain, policy)
    if isinstance(signed, ctentry.PrecertEntry):
        return _attribute_precert(signed.issuer_key_hash, entry, chain, links, policy)
    claimed = _spki_hash(chain[0]) if chain else None
    return _attribute_x509(entry, chain, claimed, links, policy)


def _chain_links(
    chain: tuple[Certificate | None, ...], policy: sigwire.verify.Policy
) -> tuple[ChainLink, ...]:
    """RFC6962§3.1¶15, ¶17: "Each following certificate MUST directly certify the one preceding it."

    One `ChainLink` per pair `chain[i+1]` -> `chain[i]`, checked over `chain[i]`'s stored TBS octets. The final
    certificate is "a root certificate accepted by the log"; its own self-signature is not a link and is not
    checked here.
    """
    links: list[ChainLink] = []
    for index in range(len(chain) - 1):
        subject, issuer = chain[index], chain[index + 1]
        if subject is None or issuer is None:
            which = index if subject is None else index + 1
            links.append(
                ChainLink(index, LinkStatus.UNKNOWN, f"chain[{which}] could not be framed")
            )
            continue
        outcome, why = _verify(subject, issuer.subject_public_key_info, policy)
        if outcome == "verified":
            links.append(ChainLink(index, LinkStatus.VERIFIED, ""))
        elif outcome == "invalid":
            links.append(
                ChainLink(
                    index,
                    LinkStatus.BROKEN,
                    f"chain[{index + 1}]'s key does not verify chain[{index}] "
                    f"(RFC6962§3.1¶15, ¶17; RFC9162§11.3¶1): {why}",
                )
            )
        else:
            links.append(ChainLink(index, LinkStatus.UNKNOWN, why))
    return tuple(links)


def _attribute_x509(
    entry: Certificate | None,
    chain: tuple[Certificate | None, ...],
    claimed: bytes | None,
    links: tuple[ChainLink, ...],
    policy: sigwire.verify.Policy,
) -> Attribution:
    builder = _Builder("x509", claimed)
    signer = _signer(builder, entry, chain, policy)
    head = chain[0] if chain else None
    if head is not None:
        psc = _has_psc_eku(head)
        if psc is None:
            builder.cannot("chain[0]'s extendedKeyUsage could not be read")
        elif psc:
            builder.finding(
                Finding.PSC_HEADS_X509_ENTRY,
                "chain[0] carries EKU 1.3.6.1.4.1.11129.2.4.4, and a Precertificate Signing Certificate "
                "signs only precertificates, never a final certificate (RFC6962§3.1¶2)",
            )
    return builder.done(signer, links)


def _attribute_precert(
    issuer_key_hash: bytes,
    entry: Certificate | None,
    chain: tuple[Certificate | None, ...],
    links: tuple[ChainLink, ...],
    policy: sigwire.verify.Policy,
) -> Attribution:
    builder = _Builder("precert", issuer_key_hash)
    signer = _signer(builder, entry, chain, policy)
    head = chain[0] if chain else None
    if not chain or head is None:
        # No chain (a finding already) or a head no reader frames (unknown already): nothing to compare to.
        return builder.done(None, links)

    psc = _has_psc_eku(head)
    final: bytes | None
    if psc is None:
        builder.cannot("chain[0]'s extendedKeyUsage could not be read")
        return builder.done(None, links)
    if psc:
        final = _check_psc(builder, head, chain, policy)
    else:
        final = _spki_hash(head)
        if issuer_key_hash != final and len(chain) > 1 and issuer_key_hash == _spki_hash(chain[1]):
            # The leaf treats chain[0] as a PSC (RFC6962§3.2¶9 rewrote the issuer to chain[1]), but chain[0]
            # lacks the EKU that makes a certificate one.
            builder.finding(
                Finding.PSC_WITHOUT_EKU,
                "issuer_key_hash names chain[1], so chain[0] signed as a Precertificate Signing Certificate, "
                "but it lacks EKU 1.3.6.1.4.1.11129.2.4.4 (RFC6962§3.1¶2)",
            )
            return builder.done(None, links)

    if final is not None:
        if issuer_key_hash == final:
            builder.proofs.add(Proof.ISSUER_KEY_HASH)
        else:
            builder.finding(
                Finding.ISSUER_KEY_HASH_MISMATCH,
                f"leaf issuer_key_hash {issuer_key_hash.hex()[:16]} is not the final CA's SPKI hash "
                f"{final.hex()[:16]} (RFC6962§3.2¶8, RFC9162§4.7¶4)",
            )
    return builder.done(final if signer is not None else None, links)


def _signer(
    builder: _Builder,
    entry: Certificate | None,
    chain: tuple[Certificate | None, ...],
    policy: sigwire.verify.Policy,
) -> bytes | None:
    """The SPKI hash of the key that verified the entry's signature, recording the proof or the failure."""
    if entry is None:
        builder.cannot("the logged certificate could not be framed")
        return None
    if not chain:
        # RFC9162§5.6¶6 only excuses an absent chain for "a submission [that] certifies itself".
        outcome, why = _verify(entry, entry.subject_public_key_info, policy)
        if outcome == "verified":
            builder.proofs.add(Proof.SIGNATURE)
            return _spki_hash(entry)
        if outcome == "invalid":
            builder.finding(
                Finding.CHAIN_MISSING,
                "the log stored no chain and the entry does not certify itself (RFC9162§5.6¶6)",
            )
        else:
            builder.cannot(
                f"empty chain, and the entry's self-signature could not be checked: {why}"
            )
        return None
    head = chain[0]
    if head is None:
        builder.cannot("chain[0] could not be framed")
        return None
    outcome, why = _verify(entry, head.subject_public_key_info, policy)
    if outcome == "verified":
        builder.proofs.add(Proof.SIGNATURE)
        return _spki_hash(head)
    if outcome == "invalid":
        builder.finding(
            Finding.CHAIN_HEAD_DID_NOT_SIGN,
            f"chain[0]'s key does not verify the entry (RFC6962§3.1¶15, ¶17; RFC9162§5.6¶6): {why}",
        )
    else:
        builder.cannot(f"the entry's signature under chain[0] could not be checked: {why}")
    return None


def _check_psc(
    builder: _Builder,
    psc: Certificate,
    chain: tuple[Certificate | None, ...],
    policy: sigwire.verify.Policy,
) -> bytes | None:
    """RFC6962§3.1¶2 for a chain head carrying the PSC EKU. Returns the final CA's SPKI hash when known."""
    try:
        is_ca = may_issue(psc)
    except Asn1Error:
        is_ca = None
    if is_ca is None:
        builder.cannot(
            "the Precertificate Signing Certificate's basicConstraints could not be read"
        )
    elif not is_ca:
        builder.finding(
            Finding.PSC_NOT_CA,
            "chain[0] carries EKU 1.3.6.1.4.1.11129.2.4.4 but is not CA:true (RFC6962§3.1¶2)",
        )
    if len(chain) < 2:
        builder.finding(
            Finding.PSC_NOT_CERTIFIED,
            "the chain ends at the Precertificate Signing Certificate; no final CA certifies it (RFC6962§3.1¶2)",
        )
        return None
    final = chain[1]
    if final is None:
        builder.cannot("chain[1], the final CA, could not be framed")
        return None
    outcome, why = _verify(psc, final.subject_public_key_info, policy)
    if outcome == "verified":
        builder.proofs.add(Proof.PSC_CERTIFIED)
    elif outcome == "invalid":
        builder.finding(
            Finding.PSC_NOT_CERTIFIED,
            f"chain[1]'s key does not verify the Precertificate Signing Certificate (RFC6962§3.1¶2): {why}",
        )
    else:
        builder.cannot(f"the PSC's signature under chain[1] could not be checked: {why}")
    return _spki_hash(final)


def _verify(subject: Certificate, spki: bytes, policy: sigwire.verify.Policy) -> tuple[_Check, str]:
    """RFC 5280 section 6.1.3 step (a)(1) over the stored TBS octets, folded into verified / invalid / unknown.

    `pkix.validity.check_signature_with_spki` verifies the TBSCertificate slice the log stored (trust model I3).
    Since pkix ea70feb it reads the inner AlgorithmIdentifier with `lenient_values=True`, so a logged certificate
    whose only fault is a value (an `&` in a PrintableString) stays verifiable. pkix still frames that TBS as DER,
    so a certificate `_read` could frame only as BER raises `MalformedCertificate` there; for that case alone the
    same check runs through `pkix.validity.check_signed_data` with the inner field read here, over the same
    stored octets, rather than calling a signature with intact signed bytes unverifiable.

    Only `SignatureInvalid` refutes. Two algorithm fields that disagree (RFC 5280 section 4.1.1.2) are a defect of
    the certificate, which says nothing about which key signed it, so that case is UNKNOWN and checked first
    (pkix would raise `SignatureInvalid` for it).
    """
    try:
        inner = _tbs_signature_field(subject.tbs_certificate)
    except Asn1Error as failure:
        return (
            "unknown",
            f"malformed: the TBSCertificate's signature field could not be read: {failure}",
        )
    if inner != subject.signature_algorithm_raw:
        return (
            "unknown",
            "the certificate's two signature algorithm fields disagree (RFC 5280 section 4.1.1.2)",
        )
    try:
        try:
            check_signature_with_spki(subject, spki, policy=policy)
        except MalformedCertificate:
            check_signed_data(
                subject.tbs_certificate,
                subject.signature_algorithm_raw,
                inner,
                subject.signature_value,
                spki,
                policy=policy,
            )
    except SignatureInvalid as failure:
        return "invalid", str(failure)
    except SignatureUnsupported as failure:
        return "unknown", f"unsupported: {failure}"
    except SignaturePolicyRefused as failure:
        return "unknown", f"policy refused: {failure}"
    except (MalformedAlgorithm, MalformedCertificate, Asn1Error) as failure:
        return "unknown", f"malformed: {failure}"
    return "verified", ""


def _tbs_signature_field(tbs: bytes) -> bytes | None:
    """TBSCertificate.signature (RFC 5280 section 4.1.2.3) as the TLV that arrived, or None if it is absent."""
    node, _ = decode(tbs, der=False)
    fields = list(node.children)
    if fields and fields[0].tag.is_context(0):
        fields.pop(0)
    return fields[1].raw if len(fields) > 1 else None


def _has_psc_eku(certificate: Certificate) -> bool | None:
    """Whether the certificate's extendedKeyUsage lists 1.3.6.1.4.1.11129.2.4.4; None if it is unreadable."""
    extension = certificate.extension(_EXTENDED_KEY_USAGE)
    if extension is None:
        return False
    try:
        return PRECERT_SIGNING_EKU in parse_extended_key_usage(extension.value)
    except Asn1Error:
        return None


def _read(certificate: bytes) -> Certificate | None:
    """Strict DER, then DER spelling with lenient values, then BER; every read keeps the stored octets."""
    for der, lenient in ((True, False), (True, True), (False, False)):
        try:
            return parse_certificate(certificate, der=der, lenient_values=lenient)
        except Asn1Error:
            continue
    return None


def _spki_hash(certificate: Certificate | None) -> bytes | None:
    return (
        None
        if certificate is None
        else hashlib.sha256(certificate.subject_public_key_info).digest()
    )
