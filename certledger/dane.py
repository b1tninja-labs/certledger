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

What the RFCs leave to the validator, and this module therefore does not decide: whether a certificate at
position 0 may serve as a trust anchor for usages 0 and 2 (RFC 6698 section 2.1.1 says "a CA certificate" for
usage 0 and "a certificate" for usage 2). Positions are reported; the path builder picks.

Errata: RFC 6698 has one on file (3594, rejected, section 2.1.1); RFC 7671 has none. RFC 6698 is also updated by
RFC 7218 (descriptive acronyms for the three fields) and RFC 8749 (DLV to Historic, and the DLV resource record
excluded); `info` was read for both and neither was read in full, so nothing here rests on them. See
`docs/rfc-map.md`.
"""

from __future__ import annotations

import enum
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass

from asn1core import Asn1Error, subject_public_key_info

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
    "ChainMatch",
    "Outcome",
    "TlsaFormatError",
    "TlsaRecord",
    "agile_subset",
    "match_chain",
    "parse_rdata",
    "select",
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
