"""`cl.v2-transitem`, `cl.v2-sct`, `cl.v2-transparency-info`: RFC 9162's TransItem family, read offline.

RFC 9162 (CT version 2.0, Experimental, 2021-12) wraps every log artifact in one envelope, the `TransItem`
of RFC9162§4.5¶2: a two-byte `VersionedTransType` followed by the structure it selects. No deployed log
speaks v2, so everything here is exercised against synthetic logs; ctspy parses the v2 STH TransItem
(`ctspy.sth.parse_sth_transitem`) and owns the TLS-style codec reused below, and its owner has declared v2
SCTs and the TransItemList out of scope for now. This module carries them, written so it could move to
ctspy unchanged.

What is here, each with the paragraph it implements:

- **The envelope** (RFC9162§4.5¶2). Seven types are defined. Anything else - an RFC 6962 reserved code
  point, experimental or private use, or a type a later version adds (RFC9162§4.5¶6) - is kept opaque with
  its raw octets. `parse_transitem` never raises: a malformed body of a known type is a `defect` on the item,
  because a list a server presented is evidence even when one member is broken.
- **The v2 SCT** (RFC9162§4.8¶2) and its signature input. RFC9162§4.8¶6 signs a whole TransItem of type
  `x509_entry_v2` or `precert_entry_v2` - not the SCT, and not the bare entry - whose body is the
  `TimestampedCertificateEntryDataV2` of RFC9162§4.7¶2. RFC9162§8.1.3¶2 builds it: timestamp and
  `sct_extensions` copied from the SCT (byte for byte, RFC9162§4.7¶6), `issuer_key_hash` the hash of the
  issuer's DER SPKI (RFC9162§4.7¶4), and the TBSCertificate reconstructed per RFC9162§8.1.2.
- **TransItemList** (RFC9162§6.3¶2) and the rule of RFC9162§6.4¶1 that a list sent in a TLS handshake MUST
  include an SCT item (`require_sct`).
- **The Transparency Information extension**, OID 1.3.101.75 (RFC9162§7.1¶1). Its extnValue MUST hold the
  TransItemList inside an additional OCTET STRING; a single-wrapped value is refused, never unwrapped one
  layer less. The certificate form (RFC9162§7.1.2¶1) and the OCSP `singleExtensions` form (RFC9162§7.1.1¶1,
  RFC6960§4.2.1¶15) share one parser.
- **TBS reconstruction for v2** (RFC9162§8.1.2¶3): both 1.3.101.75 and the v1 SCT list extension are
  removed. A v1 reconstruction (RFC 6962 section 3.2) removes the v1 extension only and therefore *keeps*
  1.3.101.75, which is what RFC9162 Appendix A¶4 relies on: the v2 SCTs are embedded before the v1
  precertificate is made, so v1 logs signed over them.
- **Inclusion and consistency proofs** (RFC9162§4.12¶2, RFC9162§4.11¶2), verified through `ctspy.merkle`.
  A leaf is HASH(0x00 || TransItem) of an entry item (RFC9162§4.7¶1).
- **Merkle tree leaves** (`cl.v2-leaf`, RFC9162§4.7¶1-¶2): `parse_leaf_v2` reads the `log_entry` of a v2
  get-entries response as a TransItem of type x509_entry_v2 or precert_entry_v2 over a
  `TimestampedCertificateEntryDataV2`, and hashes the exact octets served, HASH(0x00 || TransItem)
  (RFC9162§2.1.1¶5), whatever they turn out to be. A v1 leaf (the reserved_rfc6962 code points of
  RFC9162§4.5¶2) or a non-entry v2 item is a finding, because RFC9162§5.6¶3 says all leaves MUST be v2; an
  unknown type is opaque and *not* a finding, because the same paragraph forbids construing one as an error.

Verification answers are data: `True` verified, `False` refuted, `None` not decidable with what the caller
supplied (RFC9162§8.1.3¶3 - without the log's parameters an SCT cannot be validated, which is not the same as
being invalid). The signature primitive is ctspy's `verify_sha256`, the one its v1 SCT check uses; the
algorithm is the log parameter of RFC9162§4.1, supplied as the injected key, never read off the artifact.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from asn1core import Asn1Error, Tag, TagClass, decode, decode_oid, encode_length
from ctspy import certscan, merkle
from ctspy.ecdsa import EcdsaKey, verify_sha256
from ctspy.errors import CtspyError
from ctspy.sth import SignedTreeHeadV2, parse_sth_transitem
from ctspy.transcript import Reader, TranscriptError, Writer, parse_extensions

from .errors import CertLedgerError

__all__ = [
    "CONSISTENCY_PROOF_V2",
    "INCLUSION_PROOF_V2",
    "PRECERT_ENTRY_V2",
    "PRECERT_SCT_V2",
    "SCT_TYPES",
    "SIGNED_TREE_HEAD_V2",
    "TRANSPARENCY_INFORMATION_OID",
    "X509_ENTRY_V2",
    "X509_SCT_V2",
    "CertificateEntryV2",
    "ConsistencyProofV2",
    "InclusionProofV2",
    "LeafV2",
    "ProofCheck",
    "SctV2",
    "SctV2Check",
    "TransItem",
    "TransItemError",
    "TransItemList",
    "TransparencyInformation",
    "certificate_transparency_information",
    "encode_transitem",
    "encode_transitem_list",
    "parse_leaf_v2",
    "parse_transitem",
    "parse_transitem_list",
    "parse_transparency_information",
    "require_sct",
    "single_response_transparency_information",
    "v2_precert_tbs",
    "verify_consistency_v2",
    "verify_inclusion_v2",
    "verify_sct_v2",
]

# VersionedTransType, RFC9162§4.5¶2.
X509_ENTRY_V2 = 0x0100
PRECERT_ENTRY_V2 = 0x0101
X509_SCT_V2 = 0x0102
PRECERT_SCT_V2 = 0x0103
SIGNED_TREE_HEAD_V2 = 0x0104
CONSISTENCY_PROOF_V2 = 0x0105
INCLUSION_PROOF_V2 = 0x0106

TYPE_NAMES = {
    X509_ENTRY_V2: "x509_entry_v2",
    PRECERT_ENTRY_V2: "precert_entry_v2",
    X509_SCT_V2: "x509_sct_v2",
    PRECERT_SCT_V2: "precert_sct_v2",
    SIGNED_TREE_HEAD_V2: "signed_tree_head_v2",
    CONSISTENCY_PROOF_V2: "consistency_proof_v2",
    INCLUSION_PROOF_V2: "inclusion_proof_v2",
}
SCT_TYPES = frozenset({X509_SCT_V2, PRECERT_SCT_V2})
ENTRY_TYPES = frozenset({X509_ENTRY_V2, PRECERT_ENTRY_V2})
# RFC9162§4.5¶2: reserved_rfc6962(0x0000..0x00FF). A v1 MerkleTreeLeaf opens with Version v1(0) and
# MerkleLeafType timestamped_entry(0), so read as a TransItem it lands here.
RESERVED_RFC6962 = range(0x0000, 0x0100)
# RFC9162§8.1.3¶2: the entry type is chosen "depending on the SCT's TransItem type".
_ENTRY_FOR_SCT = {X509_SCT_V2: X509_ENTRY_V2, PRECERT_SCT_V2: PRECERT_ENTRY_V2}

# RFC9162§7.1¶1.
TRANSPARENCY_INFORMATION_OID = (1, 3, 101, 75)
_TRANSPARENCY_INFORMATION_DOTTED = "1.3.101.75"

# RFC9162§4.9¶3 and §4.7¶4: NodeHash and issuer_key_hash MUST match HASH_SIZE. SHA-256 is the only hash
# algorithm the registry assigns (RFC9162 section 10.2.1), so HASH_SIZE is 32.
HASH_SIZE = merkle.HASH_SIZE
_MAX_TBS = 0xFFFFFF  # opaque TBSCertificate<1..2^24-1>, RFC9162§4.7¶2

_SEQUENCE = Tag(16, True, TagClass.universal)
_OCTET_STRING = Tag(4, False, TagClass.universal)
_OID = Tag(6, False, TagClass.universal)
_BOOLEAN = Tag(1, False, TagClass.universal)
_SINGLE_EXTENSIONS = Tag(1, True, TagClass.context)


class TransItemError(CertLedgerError, ValueError):
    """Bytes that cannot be framed as the structure claimed, or a MUST of RFC 9162 they violate.

    `rule` names the paragraph, so a caller can tell a refused single wrap from a list with no SCT.
    """

    def __init__(self, message: str, *, rule: str) -> None:
        super().__init__(message)
        self.rule = rule


# --- bodies -------------------------------------------------------------------------------------------


def _log_id(reader: Reader) -> bytes:
    """`opaque LogID<2..127>` holding a DER OID's content octets (RFC9162§4.4¶2, ¶4)."""
    value = reader.opaque(length_bytes=1, minimum=2, maximum=127)
    try:
        decode_oid(value)
    except Asn1Error as exc:
        raise TranscriptError(f"LogID is not the content of a DER OID: {exc}") from exc
    return value


def _extension_vector(reader: Reader) -> bytes:
    """An `Extension <0..2^16-1>` vector, returned as its own octets (length prefix included).

    The octets are kept rather than a re-serialisation: RFC9162§4.7¶6 makes `sct_extensions` in the entry
    "byte-for-byte identical" to the SCT's. ctspy's `parse_extensions` still checks the ordering and
    uniqueness MUSTs of RFC9162§4.8¶5.
    """
    length = reader.uint16()
    raw = length.to_bytes(2, "big") + reader.take(length)
    check = Reader(raw, what=f"{reader.what}.extensions")
    parse_extensions(check)
    check.finish()
    return raw


def _node_hashes(reader: Reader) -> tuple[bytes, ...]:
    """`NodeHash path<0..2^16-1>`, each `opaque NodeHash<32..2^8-1>` of exactly HASH_SIZE (RFC9162§4.9¶3)."""
    body = Reader(reader.opaque(length_bytes=2, minimum=0, maximum=0xFFFF), what="NodeHash path")
    path: list[bytes] = []
    while body.remaining():
        node = body.opaque(length_bytes=1, minimum=32, maximum=255)
        if len(node) != HASH_SIZE:
            raise TranscriptError(
                f"NodeHash of {len(node)} bytes; RFC9162§4.9¶3 requires HASH_SIZE"
            )
        path.append(node)
    return tuple(path)


def _write_node_hashes(path: Sequence[bytes]) -> bytes:
    inner = Writer()
    for node in path:
        inner.opaque(node, length_bytes=1, minimum=32, maximum=255)
    return Writer().opaque(inner.build(), length_bytes=2, minimum=0, maximum=0xFFFF).build()


@dataclass(frozen=True, slots=True)
class CertificateEntryV2:
    """`TimestampedCertificateEntryDataV2`, RFC9162§4.7¶2. `sct_extensions` is the raw vector, prefix included."""

    timestamp: int
    issuer_key_hash: bytes
    tbs_certificate: bytes
    sct_extensions: bytes = b"\x00\x00"

    def transcript(self) -> bytes:
        return (
            Writer()
            .uint64(self.timestamp)
            .opaque(self.issuer_key_hash, length_bytes=1, minimum=32, maximum=255)
            .opaque(self.tbs_certificate, length_bytes=3, minimum=1, maximum=_MAX_TBS)
            .raw(self.sct_extensions)
            .build()
        )

    @classmethod
    def parse(cls, reader: Reader) -> CertificateEntryV2:
        timestamp = reader.uint64()
        issuer_key_hash = reader.opaque(length_bytes=1, minimum=32, maximum=255)
        if len(issuer_key_hash) != HASH_SIZE:
            raise TranscriptError(
                f"issuer_key_hash of {len(issuer_key_hash)} bytes; RFC9162§4.7¶4 requires HASH_SIZE"
            )
        tbs = reader.opaque(length_bytes=3, minimum=1, maximum=_MAX_TBS)
        return cls(timestamp, issuer_key_hash, tbs, _extension_vector(reader))


@dataclass(frozen=True, slots=True)
class SctV2:
    """`SignedCertificateTimestampDataV2`, RFC9162§4.8¶2. `sct_extensions` is the raw vector."""

    log_id: bytes
    timestamp: int
    sct_extensions: bytes
    signature: bytes

    def transcript(self) -> bytes:
        return (
            Writer()
            .opaque(self.log_id, length_bytes=1, minimum=2, maximum=127)
            .uint64(self.timestamp)
            .raw(self.sct_extensions)
            .opaque(self.signature, length_bytes=2, minimum=1, maximum=0xFFFF)
            .build()
        )

    @classmethod
    def parse(cls, reader: Reader) -> SctV2:
        log_id = _log_id(reader)
        timestamp = reader.uint64()
        extensions = _extension_vector(reader)
        signature = reader.opaque(length_bytes=2, minimum=1, maximum=0xFFFF)
        return cls(log_id, timestamp, extensions, signature)


@dataclass(frozen=True, slots=True)
class ConsistencyProofV2:
    """`ConsistencyProofDataV2`, RFC9162§4.11¶2."""

    log_id: bytes
    tree_size_1: int
    tree_size_2: int
    consistency_path: tuple[bytes, ...]

    def transcript(self) -> bytes:
        return (
            Writer()
            .opaque(self.log_id, length_bytes=1, minimum=2, maximum=127)
            .uint64(self.tree_size_1)
            .uint64(self.tree_size_2)
            .raw(_write_node_hashes(self.consistency_path))
            .build()
        )

    @classmethod
    def parse(cls, reader: Reader) -> ConsistencyProofV2:
        return cls(_log_id(reader), reader.uint64(), reader.uint64(), _node_hashes(reader))


@dataclass(frozen=True, slots=True)
class InclusionProofV2:
    """`InclusionProofDataV2`, RFC9162§4.12¶2."""

    log_id: bytes
    tree_size: int
    leaf_index: int
    inclusion_path: tuple[bytes, ...]

    def transcript(self) -> bytes:
        return (
            Writer()
            .opaque(self.log_id, length_bytes=1, minimum=2, maximum=127)
            .uint64(self.tree_size)
            .uint64(self.leaf_index)
            .raw(_write_node_hashes(self.inclusion_path))
            .build()
        )

    @classmethod
    def parse(cls, reader: Reader) -> InclusionProofV2:
        return cls(_log_id(reader), reader.uint64(), reader.uint64(), _node_hashes(reader))


Body = CertificateEntryV2 | SctV2 | SignedTreeHeadV2 | ConsistencyProofV2 | InclusionProofV2

_PARSERS: dict[int, Callable[[Reader], Body]] = {
    X509_ENTRY_V2: CertificateEntryV2.parse,
    PRECERT_ENTRY_V2: CertificateEntryV2.parse,
    X509_SCT_V2: SctV2.parse,
    PRECERT_SCT_V2: SctV2.parse,
    CONSISTENCY_PROOF_V2: ConsistencyProofV2.parse,
    INCLUSION_PROOF_V2: InclusionProofV2.parse,
}


# --- the envelope -------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TransItem:
    """One TransItem (RFC9162§4.5¶2): its raw octets always, its body when the type is defined and well formed.

    `body is None` with `defect is None` is an unknown type kept opaque; `defect` says why a body is missing
    otherwise. An item is never dropped.
    """

    raw: bytes
    versioned_type: int | None
    body: Body | None
    defect: str | None = None

    @property
    def name(self) -> str:
        if self.versioned_type is None:
            return "unframed"
        return TYPE_NAMES.get(self.versioned_type, f"unknown(0x{self.versioned_type:04x})")

    @property
    def known(self) -> bool:
        return self.versioned_type in TYPE_NAMES

    @property
    def is_sct(self) -> bool:
        """An item *of* an SCT type (RFC9162§6.4¶1 asks for the type), whether or not its body parsed."""
        return self.versioned_type in SCT_TYPES


def encode_transitem(versioned_type: int, body: bytes) -> bytes:
    """`VersionedTransType` then the selected structure, RFC9162§4.5¶2."""
    return Writer().uint16(versioned_type).raw(body).build()


def parse_transitem(data: bytes) -> TransItem:
    """Read one TransItem. Never raises: unknown types stay opaque, malformed bodies carry a `defect`."""
    if len(data) < 2:
        return TransItem(data, None, None, "shorter than the two-byte VersionedTransType")
    kind = int.from_bytes(data[:2], "big")
    if kind not in TYPE_NAMES:
        return TransItem(data, kind, None)
    try:
        if kind == SIGNED_TREE_HEAD_V2:
            body: Body = parse_sth_transitem(data)
        else:
            reader = Reader(data[2:], what=TYPE_NAMES[kind])
            body = _PARSERS[kind](reader)
            reader.finish()
    except CtspyError as exc:
        return TransItem(data, kind, None, str(exc))
    return TransItem(data, kind, body)


@dataclass(frozen=True, slots=True)
class TransItemList:
    """A parsed `TransItemList` (RFC9162§6.3¶2), every member kept in order."""

    raw: bytes
    items: tuple[TransItem, ...]

    @property
    def scts(self) -> tuple[TransItem, ...]:
        return tuple(item for item in self.items if item.is_sct)

    @property
    def has_sct(self) -> bool:
        return bool(self.scts)


def encode_transitem_list(items: Sequence[bytes]) -> bytes:
    """`SerializedTransItem trans_item_list<1..2^16-1>`, each `opaque SerializedTransItem<1..2^16-1>`."""
    inner = Writer()
    for item in items:
        inner.opaque(item, length_bytes=2, minimum=1, maximum=0xFFFF)
    return Writer().opaque(inner.build(), length_bytes=2, minimum=1, maximum=0xFFFF).build()


def parse_transitem_list(data: bytes) -> TransItemList:
    """Split a TransItemList (RFC9162§6.3¶2) and read each member with `parse_transitem`.

    The framing is the one thing that must hold: RFC9162§6.3¶3 lets a client skip a member it does not
    understand only because each is length-prefixed, so a list whose lengths do not add up cannot be split
    and is refused (`rule="6.3-framing"`). An empty list is not an encoding (`<1..2^16-1>`).
    """
    try:
        reader = Reader(data, what="TransItemList")
        body = Reader(
            reader.opaque(length_bytes=2, minimum=1, maximum=0xFFFF), what="trans_item_list"
        )
        reader.finish()
        items: list[TransItem] = []
        while body.remaining():
            items.append(parse_transitem(body.opaque(length_bytes=2, minimum=1, maximum=0xFFFF)))
    except TranscriptError as exc:
        raise TransItemError(str(exc), rule="6.3-framing") from exc
    return TransItemList(data, tuple(items))


def require_sct(items: TransItemList) -> TransItemList:
    """RFC9162§6.4¶1: a TransItemList sent in a TLS handshake MUST include an x509_sct_v2 or precert_sct_v2."""
    if not items.has_sct:
        names = ", ".join(item.name for item in items.items)
        raise TransItemError(
            f"the TransItemList holds no SCT item ({names}); RFC9162§6.4¶1 requires one",
            rule="6.4-sct-required",
        )
    return items


# --- the 1.3.101.75 extension -------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class TransparencyInformation:
    """The value of a Transparency Information extension (RFC9162§7.1¶1).

    `critical` is recorded, not refused: the extension SHOULD be noncritical, so a critical one is a finding.
    """

    items: TransItemList
    critical: bool

    @property
    def findings(self) -> tuple[str, ...]:
        return ("critical: RFC9162§7.1¶1 says SHOULD be noncritical",) if self.critical else ()


def parse_transparency_information(
    extn_value: bytes, *, critical: bool = False
) -> TransparencyInformation:
    """Read the content of the extnValue OCTET STRING of a 1.3.101.75 extension.

    RFC9162§7.1¶1: the TransItemList "MUST NOT be included directly" and "MUST be wrapped inside an
    additional OCTET STRING" (`TransparencyInformationSyntax`, ¶2). So `extn_value` must be exactly one DER
    OCTET STRING and its content the list; anything else, a bare list included, is refused with
    `rule="7.1-double-wrap"`.
    """
    try:
        node, end = decode(extn_value, der=True)
    except Asn1Error as exc:
        raise TransItemError(
            f"extnValue is not a DER OCTET STRING ({exc}); a single-wrapped TransItemList is refused",
            rule="7.1-double-wrap",
        ) from exc
    if node.tag != _OCTET_STRING or end != len(extn_value) or node.payload is None:
        raise TransItemError(
            "extnValue is not exactly one OCTET STRING holding the TransItemList",
            rule="7.1-double-wrap",
        )
    return TransparencyInformation(parse_transitem_list(node.payload), critical)


def certificate_transparency_information(certificate: bytes) -> TransparencyInformation | None:
    """The 1.3.101.75 extension of a certificate (RFC9162§7.1.2¶1), or None when it has none.

    Extensions are located by ctspy's structural walk, never by searching for the OID's bytes. A repeated
    extension is refused (RFC 5280 section 4.2 allows one instance).
    """
    try:
        _, extensions = certscan.split_certificate(certificate)
    except CtspyError as exc:
        raise TransItemError(f"certificate cannot be walked: {exc}", rule="certificate") from exc
    found = [item for item in extensions if item.oid == _TRANSPARENCY_INFORMATION_DOTTED]
    if not found:
        return None
    if len(found) > 1:
        raise TransItemError("1.3.101.75 appears more than once", rule="duplicate-extension")
    return parse_transparency_information(found[0].value, critical=found[0].critical)


def single_response_transparency_information(
    single_response: bytes,
) -> TransparencyInformation | None:
    """The 1.3.101.75 extension among an OCSP SingleResponse's `singleExtensions` (RFC9162§7.1.1¶1).

    RFC6960§4.2.1¶15: `SingleResponse ::= SEQUENCE { certID, certStatus, thisUpdate, nextUpdate [0]
    EXPLICIT OPTIONAL, singleExtensions [1] EXPLICIT Extensions OPTIONAL }`. Only the `[1]` field is read.
    RFC9162§7.1.1¶1 binds every SCT and inclusion proof inside to the certificate the certID names; that
    binding is checked by verifying each SCT against that certificate (`verify_sct_v2`), not here.
    """
    try:
        node, end = decode(single_response, der=True)
    except Asn1Error as exc:
        raise TransItemError(f"SingleResponse is not DER: {exc}", rule="ocsp") from exc
    if node.tag != _SEQUENCE or end != len(single_response):
        raise TransItemError("SingleResponse is not one SEQUENCE", rule="ocsp")
    slots = [child for child in node.children if child.tag == _SINGLE_EXTENSIONS]
    if not slots:
        return None
    if len(slots) > 1 or len(slots[0].children) != 1 or slots[0].children[0].tag != _SEQUENCE:
        raise TransItemError("singleExtensions is [1] EXPLICIT wrapping one SEQUENCE", rule="ocsp")
    found: list[TransparencyInformation] = []
    for extension in slots[0].children[0].children:
        parts = extension.children
        if (
            extension.tag != _SEQUENCE
            or not 2 <= len(parts) <= 3
            or parts[0].tag != _OID
            or parts[-1].tag != _OCTET_STRING
            or (len(parts) == 3 and parts[1].tag != _BOOLEAN)
        ):
            raise TransItemError(
                "an Extension is not OID, optional BOOLEAN, OCTET STRING", rule="ocsp"
            )
        if decode_oid(parts[0].payload or b"") != TRANSPARENCY_INFORMATION_OID:
            continue
        critical = len(parts) == 3 and parts[1].payload == b"\xff"
        found.append(parse_transparency_information(parts[-1].payload or b"", critical=critical))
    if len(found) > 1:
        raise TransItemError("1.3.101.75 appears more than once", rule="duplicate-extension")
    return found[0] if found else None


# --- TBS reconstruction and SCT verification ----------------------------------------------------------


def v2_precert_tbs(certificate: bytes) -> bytes:
    """The TBSCertificate a v2 log signed for a precert_sct_v2 embedded in `certificate` (RFC9162§8.1.2¶3).

    Both bullets of the paragraph: the Transparency Information extension and the v1 SCT list extension
    (1.3.6.1.4.1.11129.2.4.2) are removed, with every enclosing length re-encoded by ctspy's
    `tbs_without_extension`. That function reads a whole certificate, so after the first removal the TBS is
    framed again with the certificate's own signatureAlgorithm and signatureValue octets; the frame is only a
    carrier for the second walk and nothing is verified over it. Raises `TransItemError` when ctspy refuses
    (for example both are the only extensions, which RFC 5280's `SIZE (1..MAX)` leaves without an encoding).
    """
    try:
        first = certscan.tbs_without_extension(certificate, _TRANSPARENCY_INFORMATION_DOTTED)
        outer, _ = decode(certificate)
        if len(outer.children) != 3:
            raise TransItemError("a Certificate has three fields", rule="certificate")
        body = first + outer.children[1].raw + outer.children[2].raw
        framed = b"\x30" + encode_length(len(body)) + body
        return certscan.tbs_without_extension(framed, certscan.SCT_OID)
    except (CtspyError, Asn1Error) as exc:
        raise TransItemError(
            f"TBSCertificate cannot be reconstructed: {exc}", rule="8.1.2"
        ) from exc


@dataclass(frozen=True, slots=True)
class SctV2Check:
    """What became of one v2 SCT: True verified, False refuted, None not decidable (RFC9162§8.1.3¶3)."""

    item: TransItem
    verified: bool | None
    reason: str


def verify_sct_v2(
    item: TransItem,
    *,
    certificate: bytes,
    issuer_spki: bytes,
    log_id: bytes,
    log_key: EcdsaKey,
) -> SctV2Check:
    """Validate a v2 SCT for `certificate` as RFC9162§8.1.3¶2 prescribes.

    `log_id` (the OID content octets, RFC9162§4.4) and `log_key` are the log's parameters, supplied by the
    caller; the SCT only selects them. An SCT naming another log is `None` - the parameters are not held
    (RFC9162§8.1.3¶3) - and so is one whose TBSCertificate cannot be reconstructed. The signature input is
    the TransItem of type x509_entry_v2 or precert_entry_v2 (RFC9162§4.8¶6) over a
    TimestampedCertificateEntryDataV2 whose TBS is the certificate's own for x509_sct_v2 (RFC9162§8.1.2¶1)
    and `v2_precert_tbs` for precert_sct_v2 (RFC9162§8.1.2¶3), and whose `issuer_key_hash` is SHA-256 over
    `issuer_spki`, the issuer's DER SubjectPublicKeyInfo (RFC9162§4.7¶4).
    """
    sct = item.body
    if item.versioned_type not in SCT_TYPES or not isinstance(sct, SctV2):
        return SctV2Check(item, None, f"{item.name} is not a readable v2 SCT: {item.defect}")
    if sct.log_id != log_id:
        return SctV2Check(
            item, None, f"SCT names log {sct.log_id.hex()}, whose parameters are not held"
        )
    try:
        if item.versioned_type == X509_SCT_V2:
            tbs = certscan.split_certificate(certificate)[0]
        else:
            tbs = v2_precert_tbs(certificate)
    except (CtspyError, TransItemError) as exc:
        return SctV2Check(item, None, f"no TBSCertificate to verify over: {exc}")
    entry = CertificateEntryV2(
        timestamp=sct.timestamp,
        issuer_key_hash=hashlib.sha256(issuer_spki).digest(),
        tbs_certificate=tbs,
        sct_extensions=sct.sct_extensions,
    )
    message = encode_transitem(_ENTRY_FOR_SCT[item.versioned_type], entry.transcript())
    if verify_sha256(log_key, message, sct.signature):
        return SctV2Check(item, True, "signature verifies over the reconstructed entry TransItem")
    return SctV2Check(item, False, f"signature does not verify over the {len(message)}-byte entry")


# --- proofs -------------------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class ProofCheck:
    """True verified, False refuted, None not checkable against what the caller supplied."""

    verified: bool | None
    reason: str


def verify_inclusion_v2(
    item: TransItem, *, entry: bytes, log_id: bytes, tree_size: int, root_hash: bytes
) -> ProofCheck:
    """Check an inclusion_proof_v2 (RFC9162§4.12¶2) for the entry TransItem `entry` against a supplied root.

    The leaf is HASH(0x00 || TransItem) (RFC9162§4.7¶1) and the path is folded by `ctspy.merkle.verify_inclusion`
    (RFC9162 section 2.1.3.2). `tree_size` and `root_hash` must come from one verified STH. A proof for
    another log or another tree size says nothing about this root, so it is `None`, never `False`.
    """
    proof = item.body
    if item.versioned_type != INCLUSION_PROOF_V2 or not isinstance(proof, InclusionProofV2):
        return ProofCheck(None, f"{item.name} is not a readable inclusion proof: {item.defect}")
    if proof.log_id != log_id:
        return ProofCheck(None, "the proof names another log")
    if proof.tree_size != tree_size:
        return ProofCheck(None, f"the proof is for tree size {proof.tree_size}, not {tree_size}")
    entry_item = parse_transitem(entry)
    if entry_item.versioned_type not in ENTRY_TYPES:
        return ProofCheck(None, f"{entry_item.name} is not an entry TransItem")
    try:
        ok = merkle.verify_inclusion(
            merkle.leaf_hash(entry), proof.leaf_index, tree_size, proof.inclusion_path, root_hash
        )
    except merkle.ProofFormatError as exc:
        return ProofCheck(False, str(exc))
    return ProofCheck(ok, "path folds to the root" if ok else "path does not fold to the root")


def verify_consistency_v2(
    item: TransItem,
    *,
    log_id: bytes,
    first: tuple[int, bytes],
    second: tuple[int, bytes],
) -> ProofCheck:
    """Check a consistency_proof_v2 (RFC9162§4.11¶2) between two supplied (tree_size, root_hash) heads.

    Folded by `ctspy.merkle.verify_consistency` (RFC9162 section 2.1.4.2). Sizes that differ from the heads
    supplied leave the proof unchecked (`None`).
    """
    proof = item.body
    if item.versioned_type != CONSISTENCY_PROOF_V2 or not isinstance(proof, ConsistencyProofV2):
        return ProofCheck(None, f"{item.name} is not a readable consistency proof: {item.defect}")
    if proof.log_id != log_id:
        return ProofCheck(None, "the proof names another log")
    if (proof.tree_size_1, proof.tree_size_2) != (first[0], second[0]):
        return ProofCheck(None, "the proof is for other tree sizes")
    try:
        ok = merkle.verify_consistency(
            first[0], second[0], proof.consistency_path, first[1], second[1]
        )
    except merkle.ProofFormatError as exc:
        return ProofCheck(False, str(exc))
    return ProofCheck(ok, "older tree is a prefix" if ok else "proof does not fold to both roots")


# --- Merkle tree leaves -------------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class LeafV2:
    """One leaf of a v2 log's tree: the octets served, their leaf hash, and what they turned out to be.

    `leaf_hash` is HASH(0x00 || raw) (RFC9162§4.7¶1, §2.1.1¶5) over the exact bytes, never over a
    re-encoding, and it is computed for every leaf: RFC9162§5.6¶3 lets a client verify the tree "by
    treating unrecognized leaves as opaque input to the tree", so no leaf is dropped from the hash.

    `kind` is one of `x509_entry_v2`, `precert_entry_v2`, `malformed` (an entry type whose body does not
    parse), `v1` (a reserved_rfc6962 code point, RFC9162§4.5¶2), `not-entry` (a v2 type that is not an
    entry, RFC9162§4.7¶1), `unframed` (under two bytes) or `opaque` (any other type). `finding` is set for
    every kind the specification forbids and is None for an entry and for an opaque unknown type.
    """

    raw: bytes
    item: TransItem
    leaf_hash: bytes
    kind: str
    finding: str | None

    @property
    def entry(self) -> CertificateEntryV2 | None:
        body = self.item.body
        return body if isinstance(body, CertificateEntryV2) else None


def parse_leaf_v2(data: bytes) -> LeafV2:
    """Classify a served `log_entry` (RFC9162§5.6¶2) and hash it. Never raises."""
    item = parse_transitem(data)
    leaf_hash = merkle.leaf_hash(data)
    kind_code = item.versioned_type
    if kind_code is None:
        return LeafV2(data, item, leaf_hash, "unframed", f"leaf is {item.defect}")
    if kind_code in ENTRY_TYPES:
        if item.body is None:
            return LeafV2(
                data,
                item,
                leaf_hash,
                "malformed",
                f"{item.name} whose TimestampedCertificateEntryDataV2 (RFC9162§4.7¶2) does not "
                f"parse: {item.defect}",
            )
        return LeafV2(data, item, leaf_hash, item.name, None)
    if kind_code in RESERVED_RFC6962:
        return LeafV2(
            data,
            item,
            leaf_hash,
            "v1",
            f"leaf type 0x{kind_code:04x} is reserved_rfc6962 (a v1 leaf); RFC9162§5.6¶3: all leaves MUST "
            "be v2",
        )
    if item.known:
        return LeafV2(
            data,
            item,
            leaf_hash,
            "not-entry",
            f"leaf is a {item.name}, not x509_entry_v2 or precert_entry_v2 (RFC9162§4.7¶1, §5.6¶2)",
        )
    return LeafV2(data, item, leaf_hash, "opaque", None)
