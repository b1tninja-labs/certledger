"""Entries are not certificates, and the store exists to keep both counts honest.

`cl.dedupe`. PLAN.md gives an Entry the identity "SHA-256 of the TBSCertificate" and warns that raw counts
are meaningless without the dedupe, because one certificate is logged in several logs. Measured on production
bytes for this repository's corpus, the gap has more structure than that sentence, and the causes have to be
distinguishable or the store publishes a number nobody can explain:

- **The same certificate in several logs.** One identity, several entries. This is the case the row names.
- **The same certificate twice in one log.** A resubmission. Real: the captured Cloudflare prefix contains
  one, which is why the corpus fixture is sized by where the duplicates are rather than by a round number.
- **An entry this codec cannot parse.** Recorded with `parse_issue` set and an identity still computed,
  because the alternative is a store whose counts go quiet. RFC 6962 section 4.6 is explicit that a client
  "MUST NOT construe an unrecognized MerkleLeafType or LogEntryType value as an error" while still being able
  to verify the tree, so an entry whose contents are opaque still gets a record - keyed on the leaf octets
  the tree hashes, which is the only identity available for something that cannot be read.

Two rules keep the identities meaningful. A precert entry's identity comes from the **leaf's**
`TBSCertificate`, never from the precertificate stored beside it: the leaf is what the tree hashes, and the
stored copy is unsigned and encoded differently - RFC 6962 section 3.2 paragraph 9 rewrites its issuer and
Authority Key Identifier when a Precertificate Signing Certificate was used, so 35% of production precerts
do not match their own stored copy byte for byte. And every record carries the `Receipt` for the fetch that
produced it (I6), including whether the transport was trusted at all: for the corpus in `tests/fixtures` it
was not, and that is recorded rather than hidden, because the bytes are believed by the log's signature and
not by TLS.

One distinction this store does **not** fold: a final certificate that embeds its SCT list has a different
TBSCertificate from the precertificate it was issued from, by exactly the extension RFC 6962 section 3.2
paragraph 9 names as the reconstructible difference. Both are recorded - `identity` keeps them apart and
`has_sct_extension` says which is which - so the number of certificates that such a normalisation would
merge stays a measured quantity rather than a silent decision.

`cl.precert-signed-facts` (trust model I2): for a precert entry the subject SPKI, the cA flag, the SCT
extension, the names and the validity window are read from the leaf's `tbs_certificate` - the TBSCertificate
the tree hashes and the log signed (RFC6962§3.2¶5 and ¶9; RFC9162§3.2¶3 for version 2) - and never from the
precertificate in `extra_data`, which RFC 6962 section 4.6 leaves unsigned. That precertificate is kept in
`certificate` as raw bytes, and `precert_binding` (`cl.precert-binding`, `certledger.precert`) says whether it
is the document the log signed. `signed_certificate()` is the one door to the signed facts.
"""

from __future__ import annotations

import hashlib
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass

from asn1core import (
    Asn1Error,
    Certificate,
    CertificateParts,
    Node,
    certificate_parts,
    decode,
    der_violations,
    parse_certificate,
)
from ctspy import entry as ctentry
from ctspy import merkle
from ctspy.errors import CtspyError

from .errors import CertLedgerError
from .precert import PrecertBinding, bind_precertificate, certificate_from_tbs
from .receipt import Receipt

__all__ = [
    "DerFinding",
    "EntryConflict",
    "EntryRecord",
    "EntryStats",
    "EntryStore",
    "certificate_ca_flag",
    "leaf_timestamp_ms",
]

BASIC_CONSTRAINTS_OID = (2, 5, 29, 19)
SCT_LIST_OID = (1, 3, 6, 1, 4, 1, 11129, 2, 4, 2)
# RFC 9162 section 7.1.2: the v2 transparency information extension, which carries v2 SCTs. Defined here
# rather than imported from `transitem` so this module keeps no dependency on the v2 parser.
TRANSPARENCY_INFORMATION_OID = (1, 3, 101, 75)


class EntryConflict(CertLedgerError):
    """A log served two different leaves at one index. The tree changed underneath the store."""


@dataclass(frozen=True, slots=True)
class DerFinding:
    """One way a logged certificate departs from canonical DER, as data: the rule's name and where it was seen.

    `rule` is asn1core's vocabulary (`printable-charset` for an `&` in a PrintableString, X.680 Table 10) and
    `offset` is a position in the stored certificate octets, or None when asn1core gives none. It is the record
    of *why* `EntryRecord.der_strict` is False, so a store can count certificates by violated rule instead of by
    a bare boolean (`cl.der-finding`).
    """

    rule: str
    message: str
    offset: int | None


@dataclass(frozen=True, slots=True)
class EntryRecord:
    """One leaf from one log: the identity it establishes, what could be read out of it, and its receipt."""

    log_id: bytes
    index: int
    leaf: bytes
    leaf_sha256: bytes
    entry_type: str
    identity: bytes
    certificate: bytes | None
    certificate_authenticated: bool
    issuer: bytes | None
    issuer_authenticated: bool
    subject_spki_sha256: bytes | None
    ca: bool | None
    has_sct_extension: bool
    chain_count: int
    parse_issue: str | None
    receipt: Receipt
    # False when the certificate parsed only under BER rules: a log accepted and hashed it although a strict
    # DER reader refuses it (for example an `&` in a PrintableString). Kept visible, never repaired.
    der_strict: bool = True
    # Why `der_strict` is False, when asn1core can say: its `der_violations` findings over the stored
    # certificate, in order. Empty for a strict certificate, and also empty for one no reader could frame
    # (that case has `parse_issue` instead). Never a repair: the certificate stays as the log held it.
    der_findings: tuple[DerFinding, ...] = ()
    # SHA-256 fingerprints of the issuers a static-CT data tile names (`certledger.tiles`), in chain order. Empty
    # for an entry read from `get-entries`, whose `chain_count` is the number of certificates it served instead.
    chain_fingerprints: tuple[bytes, ...] = ()
    # Precert entries only: whether `certificate`, the unsigned precertificate from `extra_data`, is the document
    # whose TBSCertificate the leaf carries (RFC6962§3.2¶9). None for x509 and opaque entries. A mismatch is a
    # finding kept here; no fact on this record is read from the stored precertificate either way.
    precert_binding: PrecertBinding | None = None

    def signed_certificate(self) -> Certificate | None:
        """The parsed certificate whose fields the log signed, or None when there is none to read.

        x509: the certificate inside the leaf. precert: the leaf's `tbs_certificate`, framed by
        `precert.certificate_from_tbs` so asn1core can read it; only its TBS fields are meaningful (its `raw`
        and signature are placeholders). Never the stored precertificate (trust model I2). Opaque: None.
        """
        if self.entry_type == "x509":
            return None if self.certificate is None else _parse_lenient(self.certificate)[0]
        if self.entry_type != "precert":
            return None
        tbs = _leaf_tbs(self.leaf)
        framed = None if tbs is None else certificate_from_tbs(tbs)
        return None if framed is None else _parse_lenient(framed)[0]

    @classmethod
    def from_bytes(
        cls,
        *,
        log_id: bytes,
        index: int,
        leaf_input: bytes,
        extra_data: bytes,
        receipt: Receipt,
    ) -> EntryRecord:
        """Build a record from the two base64-decoded fields a log served, and nothing else.

        Nothing here proves the entry into a tree - that is `heads.py`'s job, done once per prefix rather
        than once per entry. The promise is narrower: the identity is the one the tree commits to, and a
        certificate that will not parse is recorded as unparseable instead of disappearing.
        """
        leaf_sha256 = merkle.leaf_hash(leaf_input)
        try:
            leaf = ctentry.MerkleTreeLeaf.parse(leaf_input)
            stored = ctentry.parse_extra_data(leaf, extra_data)
        except CtspyError as failure:
            # An entry the client cannot read is still an entry in the tree (RFC 6962 section 4.6), so it is
            # stored with the only identity available for opaque bytes and the reason it stayed opaque.
            return cls(
                log_id=log_id,
                index=index,
                leaf=leaf_input,
                leaf_sha256=leaf_sha256,
                entry_type="opaque",
                identity=hashlib.sha256(leaf_input).digest(),
                certificate=None,
                certificate_authenticated=False,
                issuer=None,
                issuer_authenticated=False,
                subject_spki_sha256=None,
                ca=None,
                has_sct_extension=False,
                chain_count=0,
                parse_issue=f"{type(failure).__name__}: {failure}",
                receipt=receipt,
                der_strict=False,
            )

        signed = leaf.entry.entry
        tbs: bytes
        issuer: bytes | None
        binding: PrecertBinding | None = None
        if isinstance(signed, ctentry.PrecertEntry):
            entry_type, tbs = "precert", signed.tbs_certificate
            issuer, issuer_authenticated = signed.issuer_key_hash, True
            binding = bind_precertificate(stored.certificate, tbs, stored.chain)
            # The facts are the leaf's own (I2). The framing exists only so asn1core reads a bare TBS.
            framed = certificate_from_tbs(tbs)
            facts_from = framed if framed is not None else b""
        else:
            entry_type = "x509"
            issuer, issuer_authenticated = _issuer_from_chain(stored.chain), False
            split = _split_certificate(stored.certificate)
            if split is None:
                # The log accepted bytes this codec cannot even frame. The leaf octets are what the tree
                # hashes, so they are the only identity left; the entry is kept and says why.
                return cls._opaque_x509(
                    log_id=log_id,
                    index=index,
                    leaf_input=leaf_input,
                    leaf_sha256=leaf_sha256,
                    certificate=stored.certificate,
                    authenticated=stored.authenticated,
                    issuer=issuer,
                    chain_count=len(stored.chain),
                    receipt=receipt,
                )
            tbs = split.tbs_certificate
            facts_from = stored.certificate
        subject, ca, has_sct, parse_issue, der_strict = _certificate_facts(facts_from)
        if binding is not None:
            # `der_strict` and `der_findings` describe the stored bytes in `certificate`, as for x509 entries.
            der_strict = _parse_lenient(stored.certificate)[1]
        findings = () if der_strict else _der_findings(stored.certificate)
        return cls(
            log_id=log_id,
            index=index,
            leaf=leaf_input,
            leaf_sha256=leaf_sha256,
            entry_type=entry_type,
            identity=hashlib.sha256(tbs).digest(),
            certificate=stored.certificate,
            certificate_authenticated=stored.authenticated,
            issuer=issuer,
            issuer_authenticated=issuer_authenticated,
            subject_spki_sha256=subject,
            ca=ca,
            has_sct_extension=has_sct,
            chain_count=len(stored.chain),
            parse_issue=parse_issue,
            receipt=receipt,
            der_strict=der_strict,
            der_findings=findings,
            precert_binding=binding,
        )

    @classmethod
    def _opaque_x509(
        cls,
        *,
        log_id: bytes,
        index: int,
        leaf_input: bytes,
        leaf_sha256: bytes,
        certificate: bytes,
        authenticated: bool,
        issuer: bytes | None,
        chain_count: int,
        receipt: Receipt,
    ) -> EntryRecord:
        return cls(
            log_id=log_id,
            index=index,
            leaf=leaf_input,
            leaf_sha256=leaf_sha256,
            entry_type="opaque",
            identity=hashlib.sha256(leaf_input).digest(),
            certificate=certificate,
            certificate_authenticated=authenticated,
            issuer=issuer,
            issuer_authenticated=False,
            subject_spki_sha256=None,
            ca=None,
            has_sct_extension=False,
            chain_count=chain_count,
            parse_issue="certificate could not be framed even under BER rules",
            receipt=receipt,
            der_strict=False,
        )

    def summary(self) -> str:
        return (
            f"{self.log_id.hex()[:12]}@{self.index} {self.entry_type} id={self.identity.hex()[:12]} "
            f"issuer={(self.issuer or b'none').hex()[:12]} ca={self.ca} chain={self.chain_count}"
            + (f" issue={self.parse_issue}" if self.parse_issue else "")
        )


def _leaf_tbs(leaf_input: bytes) -> bytes | None:
    """The `tbs_certificate` a precert leaf signs, or None if the leaf is not a readable precert leaf."""
    try:
        signed = ctentry.MerkleTreeLeaf.parse(leaf_input).entry.entry
    except CtspyError:
        return None
    return signed.tbs_certificate if isinstance(signed, ctentry.PrecertEntry) else None


def _issuer_from_chain(chain: tuple[bytes, ...]) -> bytes | None:
    """SHA-256 over the issuer's stored SPKI, for entries that have no authenticated issuer hash.

    A precert entry carries `issuer_key_hash` inside the leaf and needs none of this. An x509 entry does:
    its issuer identity exists only in `extra_data`, which RFC 6962 section 4.6 leaves unsigned, so callers
    get `issuer_authenticated=False` beside the value. Taking the issuer from the chain rather than from the
    leaf certificate's own Issuer DN is deliberate: names collide across unrelated CAs and keys do not, which
    is why PLAN.md partitions the leaf layer by issuer SPKI and not by issuer name.
    """
    if not chain:
        return None
    parsed, _, _ = _parse_lenient(chain[0])
    return None if parsed is None else hashlib.sha256(parsed.subject_public_key_info).digest()


def _der_findings(certificate: bytes) -> tuple[DerFinding, ...]:
    """asn1core's `der_violations` over the stored certificate, as `DerFinding`s; empty if it cannot say.

    asn1core refuses to list violations for bytes it cannot frame at all (those are not violations of DER
    alone), and a certificate in that state is recorded with `parse_issue` elsewhere, so the refusal is an
    empty tuple here and not an exception that would stop a walk.
    """
    try:
        found = der_violations(certificate)
    except Asn1Error:
        return ()
    return tuple(DerFinding(item.rule, item.message, item.offset) for item in found)


def _split_certificate(certificate: bytes) -> CertificateParts | None:
    """The TBS slice of a logged certificate, strict DER first and BER second, or None if neither frames it.

    A log hashes whatever it accepted (RFC 6962 section 4.6 gives a monitor no licence to refuse an entry it
    can still verify into the tree), and some production certificates carry spellings a strict DER reader
    refuses - measured: `&` (0x26) in a PrintableString, which X.680 Table 10 does not allow. The slices are
    the original octets either way, so identity stays the SHA-256 of what the log actually held.
    """
    for der in (True, False):
        try:
            return certificate_parts(certificate, der=der)
        except Asn1Error:
            continue
    return None


def _parse_lenient(certificate: bytes) -> tuple[Certificate | None, bool, str | None]:
    """(parsed certificate or None, whether the strict DER read succeeded, the failure if None).

    Three reads, narrowest first (`cl.der-finding-lenient-values`): strict DER; DER spelling with value rules
    bent (`lenient_values=True`, which keeps a character outside its type's alphabet and lists it in the
    certificate's `defects`); then BER. A certificate whose only fault is a value, like `&` in a
    PrintableString, is therefore read with its DER spelling intact and no BER tolerance applied, and only a
    certificate whose spelling is not DER (a non-minimal length, say) reaches the BER read.
    """
    try:
        return parse_certificate(certificate), True, None
    except Asn1Error:
        pass
    try:
        return parse_certificate(certificate, lenient_values=True), False, None
    except Asn1Error:
        pass
    try:
        return parse_certificate(certificate, der=False), False, None
    except Asn1Error as failure:
        return None, False, f"{type(failure).__name__}: {failure}"


def _basic_constraints_ca(value: bytes) -> bool | None:
    """cA out of a basicConstraints value (RFC 5280 section 4.2.1.9), read as a structure.

    `BasicConstraints ::= SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER OPTIONAL }`, so an
    empty SEQUENCE means cA is FALSE by default and the first child is the BOOLEAN only if its tag says so.
    Any other shape, trailing octets included, returns None ("said something unreadable") rather than a guess;
    the former byte search for `01 01 FF` matched inside an INTEGER or an OCTET STRING of another encoding.
    """
    try:
        node, end = decode(value)
    except Asn1Error:
        return None
    if end != len(value) or node.tag.number != 16 or not node.constructed:
        return None
    return _ca_from_sequence(node)


def _ca_from_sequence(node: Node) -> bool | None:
    children = list(node.children)
    ca = False
    if children and children[0].tag.number == 1 and not children[0].constructed:
        flag = children.pop(0)
        if flag.payload is None or len(flag.payload) != 1:
            return None
        ca = flag.payload != b"\x00"
    # What may remain is the optional pathLenConstraint INTEGER and nothing else.
    if len(children) > 1 or any(c.tag.number != 2 or c.constructed for c in children):
        return None
    return ca


def _certificate_facts(
    certificate: bytes,
) -> tuple[bytes | None, bool | None, bool, str | None, bool]:
    """(subject SPKI hash, cA flag, SCT-extension present, parse problem, strict DER read succeeded).

    The cA flag is `None` when the certificate carries no basicConstraints at all, which RFC 5280 section
    4.2.1.9 treats as "not a CA" but which is worth distinguishing from an explicit `cA=FALSE`: the difference
    is between a certificate that says it is an end entity and one that never said anything. It is also `None`
    when the extension is present but unreadable.
    """
    parsed, strict, failure = _parse_lenient(certificate)
    if parsed is None:
        return None, None, False, failure, False
    ca: bool | None = None
    has_sct = False
    for extension in parsed.extensions:
        if extension.oid == BASIC_CONSTRAINTS_OID:
            ca = _basic_constraints_ca(extension.value)
        elif extension.oid in (SCT_LIST_OID, TRANSPARENCY_INFORMATION_OID):
            has_sct = True
    return hashlib.sha256(parsed.subject_public_key_info).digest(), ca, has_sct, None, strict


def leaf_timestamp_ms(leaf: bytes) -> int | None:
    """The v1 leaf's timestamp, milliseconds since 1970-01-01, or None when the leaf does not parse.

    RFC 6962 section 3.4 paragraph 8: the timestamp is the signed certificate timestamp for this
    entry. RFC 6962 section 3.2 paragraph 13: NTP time, leap seconds ignored.
    """
    try:
        parsed = ctentry.MerkleTreeLeaf.parse(leaf)
    except CtspyError:
        return None
    stamp = parsed.entry.timestamp
    if not isinstance(stamp, int) or isinstance(stamp, bool) or stamp < 0:
        return None
    return stamp


def certificate_ca_flag(certificate: bytes) -> bool | None:
    """The basicConstraints `cA` of one certificate, as `EntryRecord.ca` reads it: True, False, or None.

    None means no basicConstraints, an unreadable one, or a certificate no reader can frame; the three are
    deliberately one answer here, because a caller asking "is this certainly a CA" must treat all of them as no.
    """
    return _certificate_facts(certificate)[1]


@dataclass(frozen=True, slots=True)
class EntryStats:
    """The counts the row is about, with everything that could make them disagree kept separate."""

    entries: int
    identities: int
    logs: int
    precerts: int
    x509s: int
    opaque: int
    unparseable: int
    unattributed: int
    sct_bearing: int

    def summary(self) -> str:
        return (
            f"{self.entries} entries from {self.logs} log(s) establish {self.identities} certificate "
            f"identities ({self.precerts} precert, {self.x509s} x509, {self.opaque} opaque); "
            f"{self.unparseable} refused parsing, {self.unattributed} have no known issuer, "
            f"{self.sct_bearing} embed an SCT list"
        )


class EntryStore:
    """Entries keyed by (log, index) and grouped by identity. Append-only, and it refuses a changed history."""

    def __init__(self) -> None:
        self._by_position: dict[tuple[bytes, int], EntryRecord] = {}

    def add(self, record: EntryRecord) -> EntryRecord:
        """Store one entry. The same position with different bytes is an incident, not an update.

        A log that serves two leaves at one index has changed its tree. A consistency proof is what catches
        that properly, but this is the last place it can be noticed for free, and overwriting here would
        destroy the evidence exactly as `HeadStore` refuses to overwrite a divergent root hash.
        """
        previous = self._by_position.get((record.log_id, record.index))
        if previous is not None:
            if previous.leaf_sha256 != record.leaf_sha256:
                raise EntryConflict(
                    f"log {record.log_id.hex()} index {record.index} served two different leaves: "
                    f"{previous.leaf_sha256.hex()[:16]} and {record.leaf_sha256.hex()[:16]}"
                )
            return previous
        self._by_position[(record.log_id, record.index)] = record
        return record

    def entries(self) -> tuple[EntryRecord, ...]:
        return tuple(self._by_position.values())

    def get(self, log_id: bytes, index: int) -> EntryRecord | None:
        return self._by_position.get((log_id, index))

    def certificates(self) -> Mapping[bytes, tuple[EntryRecord, ...]]:
        """Identity to the entries carrying it. More than one entry per key is the dedupe working."""
        return _group(self._by_position.values(), lambda record: record.identity)

    def by_issuer(self) -> Mapping[bytes, tuple[EntryRecord, ...]]:
        """Entries grouped by issuing key. PLAN's Tier B partition, and the incident-shaped question."""
        return _group(
            (record for record in self._by_position.values() if record.issuer is not None),
            lambda record: record.issuer or b"",
        )

    def positions(self, log_id: bytes) -> tuple[int, ...]:
        """Every index held for this log, ascending. Holes here are why `root_hash` can answer None."""
        return tuple(
            sorted(record.index for record in self._by_position.values() if record.log_id == log_id)
        )

    def leaves(self, log_id: bytes) -> tuple[tuple[int, bytes], ...]:
        """(index, leaf octets) ascending - the input a tree hash needs, in the order the tree has it."""
        return tuple(
            (record.index, record.leaf)
            for record in sorted(
                (found for found in self._by_position.values() if found.log_id == log_id),
                key=lambda found: found.index,
            )
        )

    def root_hash(self, log_id: bytes) -> bytes | None:
        """The Merkle Tree Hash over everything held for this log, or None if the record has holes.

        A tree hash is only a statement about a tree when the leaves are a contiguous run from zero; the
        hash of a set with a hole in it is a number about nothing, and handing one back would be worse than
        admitting the record is incomplete. This is what lets a finished walk *prove* completeness by
        comparing against the signed head rather than asserting it from a counter.
        """
        held = self.leaves(log_id)
        if not held or [index for index, _ in held] != list(range(len(held))):
            return None
        return merkle.tree_hash([leaf for _, leaf in held])

    def stats(self) -> EntryStats:
        records = self.entries()
        return EntryStats(
            entries=len(records),
            identities=len(self.certificates()),
            logs=len({record.log_id for record in records}),
            precerts=sum(1 for record in records if record.entry_type == "precert"),
            x509s=sum(1 for record in records if record.entry_type == "x509"),
            opaque=sum(1 for record in records if record.entry_type == "opaque"),
            unparseable=sum(1 for record in records if record.parse_issue),
            unattributed=sum(1 for record in records if record.issuer is None),
            sct_bearing=sum(1 for record in records if record.has_sct_extension),
        )


def _group(
    records: Iterable[EntryRecord], key: Callable[[EntryRecord], bytes]
) -> Mapping[bytes, tuple[EntryRecord, ...]]:
    grouped: dict[bytes, list[EntryRecord]] = {}
    for record in records:
        grouped.setdefault(key(record), []).append(record)
    return {identity: tuple(mates) for identity, mates in grouped.items()}
