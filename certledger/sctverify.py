"""`cl.sct-verify`, `cl.sct-issuer-by-signature`, `cl.sct-rsa`: what became of each SCT a peer presented.

RFC 9162 section 8.1.3 paragraph 1: "In order to make use of a received SCT, the TLS client MUST first validate
it". `endpoint` lists the log IDs of the SCTs embedded in position 0 and stops there; listing is not validating,
and a log ID is the peer's claim. This module validates, and its answer for each SCT is one of three words:

- `verified`: the signature verifies under the key pinned for the log the SCT names (trust model I2: the key comes
  from `keys.KeyRing`, never from the artifact), over the entry rebuilt from the presented bytes;
- `refuted`: the log is pinned, the algorithm is one this module verifies, the issuer is identified, and the
  signature does not verify over any entry the SCT could be about;
- `undecided`: anything short of that. An unpinned log (RFC 9162 section 8.1.3 paragraph 3: without the log's
  parameters a client "cannot attempt to validate the SCT"), an algorithm this module does not verify, or an
  issuer that cannot be identified. `undecided` is never reported as `refuted`, because calling a log forged
  because nobody here pinned it is the unknown-as-false failure the trust model forbids.

**The issuer is chosen by signature, not by position** (RFC 6962 section 3.2 paragraph 8 and RFC 9162 section 4.7
paragraph 4: `issuer_key_hash` is the hash of the key of the CA that issued the certificate). The peer chose the
order of the chain, and TLS 1.3 only says each following certificate "SHOULD" certify the one before it (RFC 9846
section 4.5.1 paragraph 7; paragraph 8 asks receivers to handle "arbitrary orderings"). So `choose_issuer` takes,
from the presented certificates after the leaf, the first whose subject matches the leaf's issuer (asn1core's RFC
5280 section 7.1 comparison) **and** whose key verifies the leaf's signature (`pkix.validity.
check_signature_with_spki`, over the stored tbsCertificate octets). That identifies the issuer; it decides no
trust. When no presented certificate qualifies, every SCT whose log is pinned is `undecided`, never `refuted`.

**RSA logs.** RFC 6962 section 2.1.4 paragraph 1 lets a log sign with ECDSA P-256 or RSASSA-PKCS1-v1_5 SHA-256 with
a key of at least 2048 bits. ECDSA SCTs go to `ctspy.sct.verify`; RSA SCTs go to `ctspy.loglist.
verify_pkcs1_sha256` over the same transcript (`MerkleTreeLeaf.sct_transcript`), with the same identity check
(`log_id` is SHA-256 over the pinned DER SPKI, RFC 6962 section 3.2 paragraph 7). The key comes from the pin file
(`keys.KeyRing.load` accepts an RSA SPKI of at least 2048 bits and refuses a shorter one), parsed once by
`keys.LogPin.public_key`, so this module and `keys.verify_sth` read the same key the same way. A pinned Ed25519
key is a v2 parameter (RFC 9162 section 10.2.2, Table 11) that RFC 6962 section 2.1.4 paragraph 1 does not allow a
v1 log, so a v1 SCT naming such a log is `undecided`.

`ctspy.sct.verify_embedded` answers the same question for ECDSA logs, and since ctspy 5bf8688 it tries every
presented certificate as the issuer. This module does not delegate to it, because it adds two things that function
does not have: the issuer must have *signed the leaf*, and RSA logs are verified. The tests check that both agree
wherever both answer.
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

from asn1core import Asn1Error, names_equal, parse_certificate
from ctspy import certscan, loglist
from ctspy import sct as ctsct
from ctspy.ecdsa import EcdsaKey
from ctspy.entry import MerkleTreeLeaf, PrecertEntry, TimestampedEntry, X509Entry
from ctspy.errors import CtspyError, VerificationError
from pkix.errors import PkixError, SignatureInvalid
from pkix.validity import check_signature_with_spki

from .keys import KeyRing, LogPin, PinProblem, UnknownLogKey

__all__ = [
    "REFUTED",
    "UNDECIDED",
    "VERIFIED",
    "EmbeddedSctReport",
    "IssuerChoice",
    "SctVerdict",
    "choose_issuer",
    "judge",
    "precert_entry",
    "verify_embedded",
    "x509_entry",
]

VERIFIED = "verified"
REFUTED = "refuted"
UNDECIDED = "undecided"

# RFC 5246 section 7.4.1.4.1, the v1 SCT's algorithm octets: sha256(4) with ecdsa(3) or rsa(1).
_SHA256 = 4
_ECDSA = 3
_RSA = 1


@dataclass(frozen=True, slots=True)
class SctVerdict:
    """One SCT and what became of it. `log` is the pin's description when the log is pinned."""

    log_id: str
    timestamp: int
    verdict: str
    reason: str
    log: str | None = None
    entry_type: str | None = None
    """Which signed entry verified (`precert_entry` or `x509_entry`), only when `verdict` is `verified`."""


@dataclass(frozen=True, slots=True)
class IssuerChoice:
    """Which presented certificate issued the leaf, as shown by its signature, or why none could be named."""

    position: int | None
    spki: bytes | None
    reason: str

    @property
    def identified(self) -> bool:
        return self.spki is not None


@dataclass(frozen=True, slots=True)
class EmbeddedSctReport:
    """The SCTs embedded in position 0 (RFC 6962 section 3.3 paragraph 4), each judged.

    `readable` False means the extension or the list inside it could not be read: that is not "no SCTs", and
    `scts` is empty only because nothing could be judged.
    """

    readable: bool
    issuer: IssuerChoice
    scts: tuple[SctVerdict, ...]
    detail: str | None = None


def choose_issuer(presented: Sequence[bytes]) -> IssuerChoice:
    """The first presented certificate after the leaf whose subject is the leaf's issuer and whose key signed it.

    Position is reported only as where the peer happened to put it. A certificate whose name matches but whose
    key does not verify the leaf is passed over (it is a different CA with the same name, or a cross-certificate
    for another key); a signature pkix cannot check (an unsupported algorithm, a policy refusal, unparseable
    bytes) leaves the candidate unconfirmed rather than accepted.
    """
    if not presented:
        return IssuerChoice(None, None, "no certificate was presented")
    try:
        leaf = parse_certificate(presented[0])
    except Asn1Error as exc:
        return IssuerChoice(None, None, f"the leaf cannot be parsed: {exc}")
    notes: list[str] = []
    for position, candidate_der in enumerate(presented[1:], start=1):
        try:
            candidate = parse_certificate(candidate_der)
        except Asn1Error as exc:
            notes.append(f"position {position} cannot be parsed ({exc})")
            continue
        if not names_equal(candidate.subject, leaf.issuer):
            continue
        try:
            check_signature_with_spki(presented[0], candidate.subject_public_key_info)
        except SignatureInvalid:
            notes.append(
                f"position {position} has the issuer's name but its key did not sign the leaf"
            )
            continue
        except (PkixError, Asn1Error) as exc:
            notes.append(f"position {position}: the leaf's signature could not be checked ({exc})")
            continue
        return IssuerChoice(
            position,
            candidate.subject_public_key_info,
            f"position {position} is named as the leaf's issuer and its key verifies the leaf's signature",
        )
    detail = "; ".join(notes) if notes else "no presented certificate is named as the leaf's issuer"
    return IssuerChoice(None, None, f"the issuer is not identified: {detail}")


def precert_entry(
    certificate: bytes, issuer_spki: bytes, timestamp: int, extensions: bytes
) -> TimestampedEntry:
    """The `PreCert` signed entry rebuilt from a final certificate (RFC 6962 section 3.2 paragraphs 5, 8 and 9)."""
    return TimestampedEntry(
        timestamp=timestamp,
        entry=PrecertEntry(
            hashlib.sha256(issuer_spki).digest(), certscan.tbs_without_sct(certificate)
        ),
        extensions=extensions,
    )


def x509_entry(certificate: bytes, timestamp: int, extensions: bytes) -> TimestampedEntry:
    """The `x509_entry` signed entry: the certificate itself (RFC 6962 section 3.2 paragraphs 10 and 15)."""
    return TimestampedEntry(
        timestamp=timestamp, entry=X509Entry(certificate), extensions=extensions
    )


def _pin_kind(pin: LogPin) -> tuple[str, EcdsaKey | tuple[int, int] | None, str]:
    """The pinned key as something this module can verify with: ("ecdsa", key), ("rsa", (n, e)) or a reason.

    `LogPin.public_key` is the one parser, and it refuses RSA under 2048 bits (RFC 6962 section 2.1.4 paragraph 1)
    even for a pin built in code rather than loaded.
    """
    try:
        key = pin.public_key()
    except PinProblem as exc:
        return "unknown", None, f"the pinned {exc}"
    if isinstance(key, EcdsaKey):
        return "ecdsa", key, ""
    if isinstance(key, tuple):
        return "rsa", key, ""
    return (
        "unknown",
        None,
        "the pinned key is Ed25519, a v2 algorithm (RFC 9162 section 10.2.2, Table 11) that RFC 6962 section "
        "2.1.4 paragraph 1 does not allow a v1 log; this v1 SCT is not judged",
    )


def _check(
    item: ctsct.SignedCertificateTimestamp,
    entry: TimestampedEntry,
    key: EcdsaKey | tuple[int, int],
    pin: LogPin,
) -> str | None:
    """None when the SCT's signature verifies over `entry`, otherwise why not."""
    leaf = MerkleTreeLeaf.parse(b"\x00\x00" + entry.transcript())
    if isinstance(key, EcdsaKey):
        try:
            ctsct.verify(item, leaf, key)
        except VerificationError as exc:
            return str(exc)
        return None
    if item.log_id != hashlib.sha256(pin.key_der).digest():
        return (
            "the SCT's log id is not SHA-256 over the pinned key (RFC 6962 section 3.2 paragraph 7)"
        )
    if loglist.verify_pkcs1_sha256(leaf.sct_transcript(), item.signature, *key):
        return None
    return "the RSASSA-PKCS1-v1_5 SHA-256 signature does not verify over the leaf transcript"


def judge(
    item: ctsct.SignedCertificateTimestamp,
    entries: Sequence[tuple[str, TimestampedEntry]] | None,
    ring: KeyRing,
    *,
    missing: str = "the signed entry cannot be rebuilt",
) -> SctVerdict:
    """Judge one SCT against the pinned key for the log it names, over the candidate signed entries.

    `entries` are (entry type, entry) pairs, every reading of the signed entry the context allows; None means the
    entry could not be rebuilt (`missing` says why), which leaves the SCT `undecided`. The order of tests is:
    pinned, algorithm supported, algorithm matching the pinned key, entry available, signature.
    """
    log_id = item.log_id.hex()
    try:
        pin = ring.by_log_id(item.log_id)
    except UnknownLogKey:
        return SctVerdict(
            log_id,
            item.timestamp,
            UNDECIDED,
            "the log is not pinned; RFC 9162 section 8.1.3 paragraph 3: it cannot be validated",
        )
    declared = (item.hash_algorithm, item.signature_algorithm)
    if declared not in ((_SHA256, _ECDSA), (_SHA256, _RSA)):
        return SctVerdict(
            log_id,
            item.timestamp,
            UNDECIDED,
            f"the SCT declares hash {declared[0]} and signature {declared[1]}, which this module does not verify",
            pin.description,
        )
    kind, key, why = _pin_kind(pin)
    if key is None:
        return SctVerdict(log_id, item.timestamp, UNDECIDED, why, pin.description)
    wanted = _ECDSA if kind == "ecdsa" else _RSA
    if declared[1] != wanted:
        return SctVerdict(
            log_id,
            item.timestamp,
            REFUTED,
            f"the SCT declares signature algorithm {declared[1]} but the key pinned for this log is {kind}, "
            "so the log cannot have produced it",
            pin.description,
        )
    if entries is None:
        return SctVerdict(log_id, item.timestamp, UNDECIDED, missing, pin.description)
    failures: list[str] = []
    for entry_type, entry in entries:
        failure = _check(item, entry, key, pin)
        if failure is None:
            return SctVerdict(
                log_id,
                item.timestamp,
                VERIFIED,
                f"the {kind} signature verifies over the {entry_type} under the pinned key",
                pin.description,
                entry_type,
            )
        failures.append(f"{entry_type}: {failure}")
    return SctVerdict(log_id, item.timestamp, REFUTED, "; ".join(failures), pin.description)


def verify_embedded(presented: Sequence[bytes], ring: KeyRing) -> EmbeddedSctReport:
    """Judge every SCT embedded in `presented[0]`, with the issuer chosen by `choose_issuer`.

    RFC 9162 section 8.1.3 paragraph 1 (validate before use) and RFC 6962 section 3.3 paragraph 4 (clients
    reconstruct the original TBSCertificate to verify the SCT signature). Embedded SCTs are always over a
    `precert_entry`. Never raises for anything in the presented bytes: an unreadable extension is
    `readable=False` with the reason.
    """
    if not presented:
        return EmbeddedSctReport(
            False, IssuerChoice(None, None, "nothing presented"), (), "no leaf"
        )
    leaf = presented[0]
    try:
        payload = certscan.embedded_sct_list(leaf)
        scts = () if payload is None else ctsct.parse_list(payload)
    except (CtspyError, ValueError) as exc:
        return EmbeddedSctReport(
            False,
            IssuerChoice(None, None, "not attempted"),
            (),
            f"the SCT extension cannot be read: {exc}",
        )
    issuer = choose_issuer(presented)
    verdicts: list[SctVerdict] = []
    for item in scts:
        entries: list[tuple[str, TimestampedEntry]] | None = None
        missing = issuer.reason
        if issuer.spki is not None:
            try:
                entries = [
                    (
                        "precert_entry",
                        precert_entry(leaf, issuer.spki, item.timestamp, item.extensions),
                    )
                ]
            except (CtspyError, ValueError) as exc:
                missing = f"the precertificate TBS cannot be rebuilt: {exc}"
        verdicts.append(judge(item, entries, ring, missing=missing))
    return EmbeddedSctReport(True, issuer, tuple(verdicts))
