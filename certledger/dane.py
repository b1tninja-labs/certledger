"""`cl.tlsa-match`: does a TLSA association match a presented certificate chain? A pure function.

RFC 6698 section 2.1 defines the record (certificate usage, selector, matching type, association data) and
RFC 7671 updates how a client treats a set of them. This module is exactly the comparison and the record
filtering, and nothing else, because everything around it is somebody else's job:

- **No DNS and no DNSSEC.** Section 4.1 makes DNSSEC state the gate: only the records of a *secure* RRset may be
  handed in, and an RRset that is bogus must stop the connection before any record is read. A caller that has not
  established "secure" must not call this. That is trust model I7 (never silently downgrade): the failure of
  that check moves data to `UNAUTHENTICATED` in `states.py`, and this module cannot see it happen.
- **No PKIX.** Usages 0 and 1 additionally demand that the chain pass path validation; usage 2 demands path
  validation to the matched certificate as the anchor. Those are the path builder's questions. `match_chain`
  answers only "which presented certificates does an association select", and says so for usages 0 and 2 by
  reporting every position instead of choosing one.
- **No network.** The chain is whatever a handshake presented, as DER, end-entity certificate first
  (RFC 7671 section 5.2.2: the sender's certificate comes first).

Where each rule comes from, read through rfclib on 2026-11-13:

- usage, selector and matching-type code points: RFC 6698 sections 2.1.1 (0 PKIX-TA, 1 PKIX-EE, 2 DANE-TA,
  3 DANE-EE), 2.1.2 (0 whole `Certificate`, 1 `SubjectPublicKeyInfo`) and 2.1.3 (0 exact, 1 SHA-256, 2 SHA-512);
- usages 1 and 3 match the end-entity certificate: sections 2.1.1 and 4.1 paragraph 9 ("match each certificate
  association with the TLS server's end entity certificate");
- an association with a usage, selector or matching type the client does not understand, or with malformed
  association data, is **unusable**: section 4.1 paragraph 7. A digest of the wrong length is malformed
  (RFC 7671 section 9 paragraph 4: "incorrect digest length");
- zero usable associations means TLS proceeds without TLSA input, one or more usable associations none of which
  matches means the handshake must be aborted: section 4.1 paragraph 9. `Outcome` keeps those two apart, because
  "no usable records" and "records that did not match" are different answers and collapsing them is how a
  downgrade hides (trust model I7, I8);
- digest agility (RFC 7671 section 9 paragraph 4): after discarding unusable records, for each (usage, selector)
  keep the Full(0) records and the usable records of the strongest digest the client knows; a key that matches
  only a weaker digest is **not** accepted when a stronger one is published (paragraph 7).

Position 0 as a trust anchor (`cl.dane-position-zero`, decided 2026-11-13). `match_chain` still reports every
position for usages 0 and 2, and `trust_anchor_matches` applies the rule, read from the RFCs and not from a
validator's habits:

- **usage 2 may select position 0.** RFC 6698 section 2.1.1 calls usage 2 "a certificate", with no CA
  requirement, and RFC 7671 section 5.2 paragraph 1 contemplates "2 0 0" records "that publish the server
  certificate in full". A matched position 0 is then a path of one certificate with itself as the anchor; the
  name checks of section 5.2 paragraph 5 still apply (`danepath`). That is not the only case in which the TA
  certificate may be absent from the handshake: RFC7671§5.2.2¶5 makes every "DANE-TA(2) Cert(0) Full(0)" record's
  certificate optional there, and the client MUST still verify the chain. Such a certificate is selected by no
  presented position, so `match_chain` cannot report it; `danepath.validate_dane_ta` loads it as the anchor.
- **usage 0 may select position 0 only if that certificate is a CA.** Section 2.1.1 says usage 0 specifies "a CA
  certificate ... that MUST be found in any of the PKIX certification paths", and requires "a CA certificate that
  matches the TLSA record" to be part of a valid path. A leaf that merely has the same bytes as a record is not
  that; a certificate whose basicConstraints says `cA` TRUE is. No basicConstraints, `cA` FALSE and an unreadable
  extension all fail the test (`entries.certificate_ca_flag`), and the exclusion is returned with its reason, not
  dropped. Usage 0 still needs path validation to a *trusted* root, which is not this module's.
- usages 1 and 3 match the end-entity certificate and anchor nothing.

Neither RFC says this in one sentence; it is the reading the quoted sentences support, and RFC 6698's one erratum
(3594, rejected) does not touch it.

The fallback of RFC 7671 section 5.2.3 paragraph 10 (`cl.dane-topmost-signed-by`, `topmost_signed_by`) selects no
presented certificate, so it is not a position and `match_chain` does not report it. The paragraph reads (counting
the four list items of the section's second paragraph as paragraphs): "If none of the server's certificate chain
elements match a public key specified in a TLSA record, and at least one "DANE-TA(2) SPKI(1) Full(0)" TLSA record
is available, it is RECOMMENDED that clients check to see whether or not the topmost certificate in the chain is
signed by the provided public key and has not expired, and in that case consider the server authenticated,
provided the rest of the chain passes validation, including leaf certificate name checks." `topmost_signed_by`
answers the two checks it names, signed-by and not expired, and the "none match" precondition, and nothing more:
the validation of the rest of the chain and the name check are the path builder's, and trust model I7 still
applies, so a signature algorithm or key this code cannot verify is `UNSUPPORTED` and never "forged" or
"authenticated". The signature check is `pkix.validity.check_signature_with_spki`, over the certificate's stored
`tbsCertificate` octets (trust model I3), and the validity check is `pkix.validity.check_validity` at a time the
caller supplies: this module reads no clock. `pkix` is a sibling dependency for these two functions only and
decides no trust (docs/strategy.md).

Errata: RFC 6698 has one on file (3594, rejected, section 2.1.1); RFC 7671 has none. RFC 6698 is also updated by
RFC 7218 (descriptive acronyms for the three fields) and RFC 8749 (DLV to Historic, and the DLV resource record
excluded); `info` was read for both and neither was read in full, so nothing here rests on them. See
`docs/rfc-map.md`.
"""

from __future__ import annotations

import datetime
import enum
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

import sigwire.verify
from asn1core import Asn1Error, subject_public_key_info
from pkix.errors import (
    MalformedAlgorithm,
    MalformedCertificate,
    PkixError,
    SignatureInvalid,
    SignaturePolicyRefused,
    SignatureUnsupported,
)
from pkix.validity import check_signature_with_spki, check_validity

from .entries import certificate_ca_flag
from .errors import CertLedgerError

__all__ = [
    "MATCH_FULL",
    "MATCH_SHA256",
    "MATCH_SHA512",
    "SELECTOR_CERT",
    "SELECTOR_SPKI",
    "USAGE_DANE_EE",
    "USAGE_DANE_TA",
    "USAGE_PKIX_EE",
    "USAGE_PKIX_TA",
    "AnchorMatches",
    "ChainMatch",
    "Outcome",
    "TlsaFormatError",
    "TlsaRecord",
    "TopmostSignedBy",
    "TopmostStatus",
    "agile_subset",
    "match_chain",
    "parse_rdata",
    "select",
    "topmost_signed_by",
    "trust_anchor_matches",
    "unusable_reason",
]

USAGE_PKIX_TA = 0
USAGE_PKIX_EE = 1
USAGE_DANE_TA = 2
USAGE_DANE_EE = 3
SELECTOR_CERT = 0
SELECTOR_SPKI = 1
MATCH_FULL = 0
MATCH_SHA256 = 1
MATCH_SHA512 = 2

_DIGESTS = {MATCH_SHA256: hashlib.sha256, MATCH_SHA512: hashlib.sha512}
_DIGEST_LENGTH = {MATCH_SHA256: 32, MATCH_SHA512: 64}
# RFC 7671 section 9 paragraph 3: a default order by strength, configurable by the caller.
DEFAULT_STRENGTH = (MATCH_SHA512, MATCH_SHA256)
_END_ENTITY_USAGES = frozenset({USAGE_PKIX_EE, USAGE_DANE_EE})


class TlsaFormatError(CertLedgerError, ValueError):
    """The bytes are not the RDATA of a TLSA record (fewer than the three header octets)."""


@dataclass(frozen=True, slots=True)
class TlsaRecord:
    """RFC 6698 section 2.1: three one-octet fields and the certificate association data."""

    usage: int
    selector: int
    matching: int
    data: bytes


def parse_rdata(rdata: bytes) -> TlsaRecord:
    """Read TLSA RDATA. It accepts any association data: whether that is *usable* is `unusable_reason`'s call."""
    if len(rdata) < 3:
        raise TlsaFormatError(
            f"TLSA RDATA has three header octets before the association data; got {len(rdata)}"
        )
    return TlsaRecord(rdata[0], rdata[1], rdata[2], bytes(rdata[3:]))


def unusable_reason(record: TlsaRecord) -> str | None:
    """Why RFC 6698 section 4.1 paragraph 7 makes this association unusable, or None when it is usable."""
    if record.usage not in (USAGE_PKIX_TA, USAGE_PKIX_EE, USAGE_DANE_TA, USAGE_DANE_EE):
        return f"certificate usage {record.usage} is not one of 0-3"
    if record.selector not in (SELECTOR_CERT, SELECTOR_SPKI):
        return f"selector {record.selector} is not 0 or 1"
    if record.matching not in (MATCH_FULL, MATCH_SHA256, MATCH_SHA512):
        return f"matching type {record.matching} is not 0, 1 or 2"
    if record.matching == MATCH_FULL:
        if not record.data:
            return "a Full(0) association carries no data"
    elif len(record.data) != _DIGEST_LENGTH[record.matching]:
        return (
            f"matching type {record.matching} wants {_DIGEST_LENGTH[record.matching]} octets, "
            f"the association holds {len(record.data)}"
        )
    return None


def select(certificate: bytes, selector: int) -> bytes:
    """The content a selector picks: the whole certificate (0) or its stored `SubjectPublicKeyInfo` (1).

    The SPKI is the slice of the octets the certificate holds, not a re-encoding of it (trust model I3: a
    pin over a re-encoding is a pin no CA signed). `asn1core.Asn1Error` is raised for a certificate that cannot be
    framed, which `match_chain` reports as unselectable instead of letting it end a comparison.
    """
    if selector == SELECTOR_CERT:
        return certificate
    if selector == SELECTOR_SPKI:
        try:
            return subject_public_key_info(certificate, der=True, lenient_values=True)
        except Asn1Error:
            # A strict read refused the spelling; the stored SPKI slice is the same octets either way, so
            # read leniently rather than call a presented certificate "no match" for how it is encoded.
            return subject_public_key_info(certificate, der=False, lenient_values=True)
    raise ValueError(f"selector {selector} is not 0 or 1")


def _matches(record: TlsaRecord, selected: bytes) -> bool:
    if record.matching == MATCH_FULL:
        return selected == record.data
    return _DIGESTS[record.matching](selected).digest() == record.data


class Outcome(enum.Enum):
    """The three answers RFC 6698 section 4.1 paragraph 9 gives, kept apart."""

    NO_USABLE_RECORDS = "no-usable-records"  # TLS proceeds as if there were no TLSA input
    MATCH = "match"
    NO_MATCH = "no-match"  # usable records, none selecting the chain: the handshake must abort


@dataclass(frozen=True, slots=True)
class ChainMatch:
    """What `match_chain` found, with the evidence to explain it.

    `matched` is every (record, chain position) pair that selected, in record order and then position order.
    `unusable` pairs each discarded record with its reason, and `unselectable` lists the (record, position)
    pairs whose certificate could not be read for the selector, so an unreadable certificate is visible
    rather than silently counted as a non-match.
    """

    outcome: Outcome
    matched: tuple[tuple[TlsaRecord, int], ...] = ()
    unusable: tuple[tuple[TlsaRecord, str], ...] = ()
    unselectable: tuple[tuple[TlsaRecord, int], ...] = ()


def agile_subset(
    records: Sequence[TlsaRecord], strength: Sequence[int] = DEFAULT_STRENGTH
) -> tuple[TlsaRecord, ...]:
    """RFC 7671 section 9 paragraph 4 over *usable* records: per (usage, selector), Full(0) plus the strongest digest.

    `strength` lists matching types strongest first; a digest type absent from it is treated as weaker than any
    listed one. Records with the same (usage, selector) and a weaker digest than the strongest present are
    dropped, so a key that matches only the weaker record cannot be accepted (paragraph 7).
    """
    rank = {matching: index for index, matching in enumerate(strength)}
    worst = len(rank)
    best: dict[tuple[int, int], int] = {}
    for record in records:
        if record.matching == MATCH_FULL:
            continue
        key = (record.usage, record.selector)
        current = rank.get(record.matching, worst)
        if key not in best or current < best[key]:
            best[key] = current
    kept = []
    for record in records:
        if (
            record.matching == MATCH_FULL
            or rank.get(record.matching, worst) == best[(record.usage, record.selector)]
        ):
            kept.append(record)
    return tuple(kept)


def match_chain(
    records: Sequence[TlsaRecord],
    chain: Sequence[bytes],
    *,
    strength: Sequence[int] = DEFAULT_STRENGTH,
) -> ChainMatch:
    """Match the records of a secure TLSA RRset against a presented chain (DER, end-entity certificate first).

    Unusable records are discarded first, then digest agility is applied, then each remaining record is compared
    with the certificates its usage can select: position 0 only for usages 1 and 3, every position for usages 0
    and 2. `Outcome.MATCH` means at least one association selected a certificate; it does **not** mean the server
    is authenticated, because usages 0, 1 and 2 still need path validation and usage 3 still needs nothing but
    this match (RFC 7671 section 5.1: the name and the expiry are not checked).
    """
    usable: list[TlsaRecord] = []
    unusable: list[tuple[TlsaRecord, str]] = []
    for record in records:
        reason = unusable_reason(record)
        if reason is None:
            usable.append(record)
        else:
            unusable.append((record, reason))
    if not usable:
        return ChainMatch(Outcome.NO_USABLE_RECORDS, unusable=tuple(unusable))
    matched: list[tuple[TlsaRecord, int]] = []
    unselectable: list[tuple[TlsaRecord, int]] = []
    for record in agile_subset(usable, strength):
        if record.usage in _END_ENTITY_USAGES:
            positions: range = range(min(1, len(chain)))
        else:
            positions = range(len(chain))
        for position in positions:
            try:
                selected = select(chain[position], record.selector)
            except Asn1Error:
                unselectable.append((record, position))
                continue
            if _matches(record, selected):
                matched.append((record, position))
    outcome = Outcome.MATCH if matched else Outcome.NO_MATCH
    return ChainMatch(outcome, tuple(matched), tuple(unusable), tuple(unselectable))


@dataclass(frozen=True, slots=True)
class AnchorMatches:
    """The (record, position) pairs that may serve as a trust anchor, and those that matched but may not."""

    anchors: tuple[tuple[TlsaRecord, int], ...] = ()
    excluded: tuple[tuple[TlsaRecord, int, str], ...] = ()


def trust_anchor_matches(result: ChainMatch, chain: Sequence[bytes]) -> AnchorMatches:
    """Apply the position-zero rule (module docstring) to the usage 0 and 2 matches of `result`.

    `chain` must be the sequence `match_chain` was given. Usage 1 and 3 matches are not anchors and appear in
    neither list. Eligibility is a necessary condition for acting as a trust anchor, not a verdict: path
    validation, and for usage 0 a trusted root, remain the path builder's.
    """
    anchors: list[tuple[TlsaRecord, int]] = []
    excluded: list[tuple[TlsaRecord, int, str]] = []
    for record, position in result.matched:
        if record.usage not in (USAGE_PKIX_TA, USAGE_DANE_TA):
            continue
        if (
            record.usage == USAGE_PKIX_TA
            and position == 0
            and certificate_ca_flag(chain[0]) is not True
        ):
            excluded.append(
                (
                    record,
                    position,
                    "usage 0 names a CA certificate (RFC 6698 section 2.1.1) and the end-entity "
                    "certificate does not assert cA",
                )
            )
            continue
        anchors.append((record, position))
    return AnchorMatches(tuple(anchors), tuple(excluded))


class TopmostStatus(enum.Enum):
    """The answers of `topmost_signed_by`. Only `SIGNED` makes the topmost certificate an acceptable anchor."""

    #: No usable "2 1 0" record, no chain, or a chain element already matches a usage-2 record: the paragraph
    #: does not apply and the ordinary rule (`trust_anchor_matches`) decides.
    NOT_APPLICABLE = "not-applicable"
    #: The topmost certificate verifies under a "2 1 0" record's key and is inside its validity period.
    SIGNED = "signed"
    #: The topmost certificate is outside its validity period at the supplied time.
    NOT_CURRENT = "not-current"
    #: Every "2 1 0" key was checked and none verifies the signature.
    NOT_SIGNED = "not-signed"
    #: At least one check could not be made (an algorithm or key this code does not verify, a policy
    #: refusal, an unreadable key) and none succeeded. A statement about this code, not about the server.
    UNSUPPORTED = "unsupported"


@dataclass(frozen=True, slots=True)
class TopmostSignedBy:
    """`status`, the record whose key verified when it is `SIGNED`, and what was found otherwise."""

    status: TopmostStatus
    record: TlsaRecord | None = None
    detail: str = ""

    @property
    def eligible(self) -> bool:
        """True only for `SIGNED`; a necessary condition for acting as an anchor, not a verdict."""
        return self.status is TopmostStatus.SIGNED


def topmost_signed_by(
    records: Sequence[TlsaRecord],
    chain: Sequence[bytes],
    at: datetime.datetime,
    *,
    strength: Sequence[int] = DEFAULT_STRENGTH,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> TopmostSignedBy:
    """RFC 7671 section 5.2.3 paragraph 10: is the chain's topmost certificate signed by a "2 1 0" key?

    `chain` is the presented chain, end-entity certificate first; the topmost certificate is its last element
    (the whole chain when only the end-entity certificate was sent). `at` is the time to test the topmost
    certificate's validity at, and must be timezone-aware. A caller that gets `SIGNED` has settled two of the
    paragraph's conditions; it must still validate the rest of the chain and check the leaf's names, which is
    the path builder's. Raises `ValueError` for a naive `at`.
    """
    if at.tzinfo is None:
        raise ValueError("`at` must be timezone-aware (this module reads no clock)")
    keys = [
        record
        for record in records
        if (record.usage, record.selector, record.matching)
        == (USAGE_DANE_TA, SELECTOR_SPKI, MATCH_FULL)
        and unusable_reason(record) is None
    ]
    if not keys:
        return TopmostSignedBy(
            TopmostStatus.NOT_APPLICABLE, detail='no usable "2 1 0" record is available'
        )
    if not chain:
        return TopmostSignedBy(TopmostStatus.NOT_APPLICABLE, detail="the chain is empty")
    matches = match_chain(records, chain, strength=strength)
    if any(record.usage == USAGE_DANE_TA for record, _ in matches.matched):
        return TopmostSignedBy(
            TopmostStatus.NOT_APPLICABLE,
            detail="a chain element matches a DANE-TA(2) record, so the ordinary rule applies",
        )
    top = chain[-1]
    try:
        validity = check_validity(top, at)
    except (PkixError, Asn1Error) as exc:
        return TopmostSignedBy(
            TopmostStatus.UNSUPPORTED, detail=f"the topmost certificate is unreadable: {exc}"
        )
    if not validity.ok:
        return TopmostSignedBy(
            TopmostStatus.NOT_CURRENT,
            detail=f"the topmost certificate is {validity.reason.replace('_', ' ')} at {at.isoformat()}",
        )
    problems: list[str] = []
    for record in keys:
        try:
            check_signature_with_spki(top, record.data, policy=policy)
        except SignatureInvalid:
            continue
        except (
            SignatureUnsupported,
            SignaturePolicyRefused,
            MalformedAlgorithm,
            MalformedCertificate,
            Asn1Error,
        ) as exc:
            problems.append(f"{type(exc).__name__}: {exc}")
            continue
        return TopmostSignedBy(TopmostStatus.SIGNED, record)
    if problems:
        return TopmostSignedBy(TopmostStatus.UNSUPPORTED, detail="; ".join(problems))
    return TopmostSignedBy(
        TopmostStatus.NOT_SIGNED, detail='no "2 1 0" key verifies the topmost certificate'
    )
