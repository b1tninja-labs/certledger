"""`cl.precert-binding`: the precertificate a log stores beside a precert entry, checked against what it signed.

A precert entry has two copies of one TBSCertificate, and only one of them is evidence. The leaf's `PreCert`
holds `tbs_certificate`, which the Merkle tree hashes and the log's SCT signs (RFC 6962 section 3.2 paragraphs
5 and 9, RFC 9162 section 3.2 paragraph 3 for the version 2 precertificate). The `PrecertChainEntry` in
`extra_data` holds the precertificate the CA submitted, and RFC 6962 section 4.6 says that data is not signed.
Facts a store indexes or publishes therefore come from the leaf (trust model I2); the stored precertificate is
kept as raw bytes, and this module says whether it is the document the log signed.

RFC6962§3.2¶9 defines the relation. The leaf's `tbs_certificate` is the precertificate's TBSCertificate
"without the signature and the poison extension". When the precertificate was issued by a Precertificate
Signing Certificate (Extended Key Usage 1.3.6.1.4.1.11129.2.4.4, RFC6962§3.1¶2), the TBSCertificate "also has
its issuer changed to that of the CA that will issue the final certificate", and, when an Authority Key
Identifier is present, "also has its Authority Key Identifier changed to match the final issuer". That is
the whole tolerance: the issuer field and the AKI value, nothing else, and only when `chain[0]` really is a
Precertificate Signing Certificate whose own issuer and AKI are the values the leaf carries. RFC 9162 has no
such certificate: its precertificate's eContent "MUST contain a TBSCertificate ... that will be identical to
the TBSCertificate in the issued certificate" apart from the Transparency Information extension
(RFC9162§3.2¶3).

The answer is data on the record, never an exception: a log accepted and hashed the leaf, so a stored copy
that disagrees with it is a finding about the log or the submitter, and the walk goes on. A rewrite that
cannot be confirmed because the stored chain does not hold the issuer (a static-CT tile carries fingerprints,
not certificates) is `unverified`, never `mismatch` and never `bound`: an unverifiable fact is unknown.
"""

from __future__ import annotations

from dataclasses import dataclass

from asn1core import (
    Asn1Error,
    Node,
    Tag,
    TagClass,
    certificate_parts,
    decode,
    decode_oid,
    encode_length,
)
from asn1core import tbs_without_extension as asn1_tbs_without_extension
from ctspy import certscan
from ctspy.errors import CtspyError

__all__ = [
    "AUTHORITY_KEY_IDENTIFIER_OID",
    "BINDING_STATUSES",
    "PrecertBinding",
    "bind_precertificate",
    "certificate_from_tbs",
]

AUTHORITY_KEY_IDENTIFIER_OID = (2, 5, 29, 35)
_POISON_OID = tuple(int(arc) for arc in certscan.POISON_OID.split("."))

_SEQUENCE = Tag(16, True, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)
_VERSION_SLOT = Tag(0, True, TagClass.context)
_EXTENSIONS_SLOT = Tag(3, True, TagClass.context)
_EMPTY_BIT_STRING = b"\x03\x01\x00"

# bound: the stored precertificate, poison removed, is the leaf's TBSCertificate byte for byte.
# bound-psc-rewrite: it differs exactly by the RFC6962§3.2¶9 issuer and AKI rewrite, and chain[0] is a
#   Precertificate Signing Certificate whose issuer and AKI are the values the leaf carries.
# mismatch: it differs in anything else, or the rewrite is claimed without a Precertificate Signing
#   Certificate, or it is not a precertificate at all.
# unverified: it differs only where the rewrite is allowed, but the stored chain cannot confirm it.
# unreadable: the stored precertificate cannot be framed, so nothing about it can be compared.
BINDING_STATUSES = ("bound", "bound-psc-rewrite", "mismatch", "unverified", "unreadable")


@dataclass(frozen=True, slots=True)
class PrecertBinding:
    """Whether the stored precertificate is the document the leaf's `tbs_certificate` came from."""

    status: str
    detail: str | None = None

    @property
    def bound(self) -> bool:
        """True only when the stored copy was shown to be the signed one (exactly, or by the allowed rewrite)."""
        return self.status in ("bound", "bound-psc-rewrite")


def certificate_from_tbs(tbs: bytes) -> bytes | None:
    """A Certificate framing around a bare TBSCertificate, so asn1core's reader can read the TBS fields.

    The leaf of a precert entry carries a TBSCertificate and no signature (RFC6962§3.2¶5), and asn1core reads
    certificates. The frame is `SEQUENCE { tbs, signature AlgorithmIdentifier copied from the TBS, BIT STRING
    empty }` with a DER length. The TBS octets are the leaf's own, unchanged, so every field read out of the
    result (subject, SPKI, validity, extensions) is the signed one; the outer signature is a placeholder and
    nothing may verify, hash or publish the framed bytes. None when the TBS does not frame as a SEQUENCE
    holding an AlgorithmIdentifier where RFC 5280 section 4.1 puts `signature`.
    """
    try:
        node, end = decode(tbs)
    except Asn1Error:
        return None
    if end != len(tbs) or node.tag != _SEQUENCE:
        return None
    fields = list(node.children)
    if fields and fields[0].tag == _VERSION_SLOT:
        fields.pop(0)
    if len(fields) < 2 or fields[1].tag != _SEQUENCE:
        return None
    body = tbs + fields[1].raw + _EMPTY_BIT_STRING
    return b"\x30" + encode_length(len(body)) + body


def _stored_tbs(precertificate: bytes) -> tuple[bytes | None, PrecertBinding | None]:
    """The stored precertificate's TBSCertificate with the poison removed, or the binding that says why not.

    ctspy's strict walk first (`certscan.precert_tbs`); a precertificate it refuses for its spelling is read by
    asn1core under BER rules, because the log accepted those bytes and a strictness failure is not a mismatch.
    """
    try:
        return certscan.precert_tbs(precertificate), None
    except CtspyError:
        pass
    try:
        parts = certificate_parts(precertificate, der=False)
        node, _ = decode(parts.tbs_certificate)
    except Asn1Error as failure:
        return None, PrecertBinding("unreadable", f"{type(failure).__name__}: {failure}")
    oids = [oid for oid, _ in _extensions(node)]
    if oids.count(_POISON_OID) != 1:
        return None, PrecertBinding(
            "mismatch",
            "the stored certificate carries no single CT poison extension (RFC6962§3.1¶2)",
        )
    try:
        return asn1_tbs_without_extension(precertificate, _POISON_OID, der=False), None
    except Asn1Error as failure:
        return None, PrecertBinding("unreadable", f"{type(failure).__name__}: {failure}")


def _extensions(tbs: Node) -> list[tuple[tuple[int, ...] | None, Node]]:
    """(OID, Extension node) for each extension of a decoded TBSCertificate; OID None if unreadable."""
    slots = [field for field in tbs.children if field.tag == _EXTENSIONS_SLOT]
    if len(slots) != 1 or len(slots[0].children) != 1:
        return []
    found: list[tuple[tuple[int, ...] | None, Node]] = []
    for extension in slots[0].children[0].children:
        oid = None
        if extension.children and extension.children[0].tag == _OID:
            try:
                oid = decode_oid(extension.children[0].payload or b"")
            except Asn1Error:
                oid = None
        found.append((oid, extension))
    return found


def _extension_value(extension: Node) -> bytes | None:
    """extnValue's content (the last child, an OCTET STRING), or None for a malformed Extension."""
    if not extension.children or extension.children[-1].payload is None:
        return None
    return extension.children[-1].payload


def _rewrite_only(stored: Node, signed: Node) -> tuple[bool, str | None]:
    """(differs only in issuer and AKI, the first other difference) between two decoded TBSCertificates."""
    left, right = list(stored.children), list(signed.children)
    if len(left) != len(right):
        return False, "the two TBSCertificates have different numbers of fields"
    issuer_at = 3 if left and left[0].tag == _VERSION_SLOT else 2
    if len(left) <= issuer_at or left[0].tag != right[0].tag:
        return False, "the two TBSCertificates do not have the same shape"
    for position, (a, b) in enumerate(zip(left, right, strict=True)):
        if a.raw == b.raw or position == issuer_at:
            continue
        if a.tag != _EXTENSIONS_SLOT or b.tag != _EXTENSIONS_SLOT:
            return False, f"TBSCertificate field {position} differs"
        mine, theirs = _extensions(stored), _extensions(signed)
        if len(mine) != len(theirs):
            return False, "the extension lists differ in length"
        for (oid_a, ext_a), (oid_b, ext_b) in zip(mine, theirs, strict=True):
            if ext_a.raw == ext_b.raw:
                continue
            if oid_a != oid_b or oid_a != AUTHORITY_KEY_IDENTIFIER_OID:
                return False, f"extension {_dotted(oid_a)} differs"
            # Only the AKI's value may change; its OID and criticality are the same extension's.
            if [c.raw for c in ext_a.children[:-1]] != [c.raw for c in ext_b.children[:-1]]:
                return False, "the Authority Key Identifier differs in more than its value"
    return True, None


def _dotted(oid: tuple[int, ...] | None) -> str:
    return "?" if oid is None else ".".join(map(str, oid))


def _psc_confirms(chain: tuple[bytes, ...], stored: Node, signed: Node) -> PrecertBinding:
    """Whether chain[0] is a Precertificate Signing Certificate that accounts for the rewrite (RFC6962§3.2¶9)."""
    if not chain:
        return PrecertBinding(
            "unverified",
            "differs only by issuer/AKI, but no stored issuer certificate can confirm a "
            "Precertificate Signing Certificate",
        )
    try:
        purposes = certscan.extended_key_usage(chain[0])
    except CtspyError as failure:
        return PrecertBinding("unverified", f"chain[0] Extended Key Usage unreadable: {failure}")
    if purposes is None or certscan.PRECERT_SIGNING_OID not in purposes:
        return PrecertBinding(
            "mismatch",
            "issuer/AKI rewritten, but chain[0] is not a Precertificate Signing Certificate "
            "(EKU 1.3.6.1.4.1.11129.2.4.4, RFC6962§3.1¶2)",
        )
    try:
        psc = certificate_parts(chain[0], der=False)
        psc_tbs, _ = decode(psc.tbs_certificate)
    except Asn1Error as failure:
        return PrecertBinding("unverified", f"chain[0] unreadable: {failure}")
    issuer_at = 3 if stored.children and stored.children[0].tag == _VERSION_SLOT else 2
    if stored.children[issuer_at].raw != psc.subject:
        return PrecertBinding("mismatch", "the precertificate's issuer is not chain[0]'s subject")
    if signed.children[issuer_at].raw != psc.issuer:
        return PrecertBinding(
            "mismatch",
            "the leaf's issuer is not the issuer of the Precertificate Signing Certificate",
        )
    signed_aki = _aki(signed)
    if signed_aki is not None and signed_aki != _aki(psc_tbs):
        return PrecertBinding(
            "mismatch",
            "the leaf's Authority Key Identifier is not the Precertificate Signing Certificate's",
        )
    return PrecertBinding("bound-psc-rewrite")


def _aki(tbs: Node) -> bytes | None:
    for oid, extension in _extensions(tbs):
        if oid == AUTHORITY_KEY_IDENTIFIER_OID:
            return _extension_value(extension)
    return None


def bind_precertificate(
    precertificate: bytes, leaf_tbs: bytes, chain: tuple[bytes, ...]
) -> PrecertBinding:
    """Compare a stored precertificate with the leaf's signed `tbs_certificate` (RFC6962§3.2¶9). Never raises.

    `chain` is the `precertificate_chain` stored with it, unsigned, and is consulted only to confirm that
    chain[0] is the Precertificate Signing Certificate the rewrite requires.
    """
    derived, refusal = _stored_tbs(precertificate)
    if refusal is not None:
        return refusal
    if derived == leaf_tbs:
        return PrecertBinding("bound")
    try:
        stored, _ = decode(derived or b"")
        signed, _ = decode(leaf_tbs)
    except Asn1Error as failure:
        return PrecertBinding("unreadable", f"{type(failure).__name__}: {failure}")
    if stored.tag != _SEQUENCE or signed.tag != _SEQUENCE:
        return PrecertBinding("unreadable", "a TBSCertificate is not a SEQUENCE")
    rewrite_only, difference = _rewrite_only(stored, signed)
    if not rewrite_only:
        return PrecertBinding("mismatch", difference)
    return _psc_confirms(chain, stored, signed)
