"""`cl.dane-ta-path` and `cl.dane-ta-full-absent`: DANE-TA(2) authentication, end to end, offline.

`dane.match_chain` says which presented certificates a record selects; this module answers the question the
gate used to leave as `PATH_VALIDATION_PENDING`: does a DANE-TA(2) record, with the presented chain, authenticate
the server? Only a fully validated path to a DANE-TA(2) anchor plus a leaf name check does. PKIX-TA(0) and
PKIX-EE(1) also need a PKIX trust store, which certledger deliberately does not have (no ambient trust), so they
are never resolved here and never fall back to this path (`danegate`).

The rules, read through the primarysource `rfc_*` tools on 2026-11-14 (RFC 7671 has no errata on file):

- **The anchor is the matched certificate or key**, and the client may rely only on the chain the server sent
  (RFC7671§5.2.2¶3). The path runs from the leaf up to the anchor through the presented certificates;
  RFC7671§5.2.2¶2 quotes the TLS rule that each following certificate "MUST directly certify the one preceding
  it". The walk is `pkix.result.validate` with the anchor as a `pkix.anchors.TrustAnchor` and the presented
  certificates below it as intermediates, at a time the caller supplies (this module reads no clock).
- **A full TA certificate need not be presented.** RFC7671§5.2.2¶5: a "DANE-TA(2) Cert(0) Full(0)" record "is also
  the only type of DANE-TA(2) record for which the client MUST be able to verify the server's certificate chain
  even if the TA certificate appears only in DNS and is absent from the TLS handshake". So such a record's data,
  when no presented certificate equals it, is itself loaded as the anchor (`pkix.anchors.load_anchor`) and the
  whole presented chain is offered as intermediates. Before this module the gate answered NO_MATCH, the impostor's
  answer, for a conformant server.
- **TA constraints apply.** RFC7671§5.2.1¶2: with a Cert(0) record "the client SHOULD apply any relevant
  constraints from the TA certificate, such as, for example, path length constraints". `load_anchor` keeps the
  certificate, and `PathInputs.enforce_trust_anchor_constraints` (default True, RFC 5937) makes the walk honour its
  name constraints and controls. An SPKI(1)-matched presented certificate is loaded the same way, which can only
  narrow what validates (RFC7671§5.2.1¶3 warns its other fields are mutable, not that they must be ignored).
- **The leaf names.** RFC7671§5.2¶5 and §10.2¶3: with DANE-TA(2) the server certificate MUST carry a name that
  matches the client's reference identifiers, the TLSA base domain first; the list comes from `danenames`, and the
  check is `pkix.identity.verify_reference_identifiers` (subjectAltName only).
- **A record that publishes the server certificate itself** (RFC7671§5.2¶1, "2 0 0" records "that publish the
  server certificate in full") makes position 0 the anchor: there is no path below it to walk, and RFC 5280 §6.1.1
  applies no check to an anchor, so the name check is all that remains.
- **The topmost-signed-by fallback**, RFC7671§5.2.3¶10: when no chain element matches a TLSA record and a
  "2 1 0" record is available, it is RECOMMENDED to check that the topmost certificate is signed by the record's
  key and has not expired, and then to authenticate "provided the rest of the chain passes validation, including
  leaf certificate name checks". The first two checks are `dane.topmost_signed_by`. The rest is the same walk with
  a bare-key anchor whose name is the topmost certificate's issuer, because "The issuer name is not included in the
  subjectPublicKeyInfo" (RFC7671§5.2.3¶6) and that issuer is the only name the chain gives it.

Revocation: no RFC here requires it for DANE-TA, and certledger fetches nothing. A `revocation` checker may be
passed; without one the walk is told that unchecked revocation is accepted and `TaAttempt.revocation_checked`
records that it was not checked, so the waiver is visible rather than silent.
"""

from __future__ import annotations

import datetime
import enum
from collections.abc import Sequence
from dataclasses import dataclass

import asn1core
import sigwire.verify
from asn1core.keys import parse_algorithm_identifier
from pkix.anchors import TrustAnchor, load_anchor
from pkix.errors import PkixError
from pkix.identity import IdentityMatch, ReferenceIdentifier, verify_reference_identifiers
from pkix.result import PathInputs, PathResult, validate
from pkix.revocation import RevocationChecker

from .dane import (
    DEFAULT_STRENGTH,
    MATCH_FULL,
    SELECTOR_CERT,
    SELECTOR_SPKI,
    USAGE_DANE_TA,
    TlsaRecord,
    TopmostStatus,
    agile_subset,
    match_chain,
    topmost_signed_by,
    trust_anchor_matches,
    unusable_reason,
)
from .danenames import ReferenceIds

__all__ = [
    "DaneTaResult",
    "TaAttempt",
    "TaSource",
    "TaStatus",
    "bare_key_anchor",
    "dane_ta_candidates",
    "validate_dane_ta",
]


class TaStatus(enum.StrEnum):
    """Only `AUTHENTICATED` authenticates. `UNSUPPORTED` is a statement about this code, never about the server."""

    AUTHENTICATED = "authenticated"
    #: A path was walked and failed, or the leaf names do not match: the evidence is against the server.
    REJECTED = "rejected"
    #: pkix could not decide (an algorithm or extension it does not process): unknown, not false.
    UNSUPPORTED = "unsupported"
    #: No DANE-TA(2) record offers an anchor for this chain at all.
    NO_CANDIDATE = "no-candidate"


class TaSource(enum.StrEnum):
    """Where an attempt's anchor came from."""

    PRESENTED = "presented"  # a presented certificate a DANE-TA(2) record matched
    DNS_FULL_CERTIFICATE = (
        "dns-full-certificate"  # a "2 0 0" record's certificate, not presented (C1)
    )
    TOPMOST_SIGNED_BY = "topmost-signed-by"  # a "2 1 0" key that signed the topmost certificate


@dataclass(frozen=True, slots=True)
class TaAttempt:
    """One anchor tried: where it came from, the record, and what the walk and the name check said."""

    source: TaSource
    record: TlsaRecord
    status: TaStatus
    detail: str
    position: int | None = None
    path: PathResult | None = None
    identity: IdentityMatch | None = None
    revocation_checked: bool = False


@dataclass(frozen=True, slots=True)
class DaneTaResult:
    """The answer for one chain: `status`, the attempt that decided it, and every attempt made, in order."""

    status: TaStatus
    detail: str
    attempts: tuple[TaAttempt, ...] = ()

    @property
    def authenticated(self) -> bool:
        """True only for `AUTHENTICATED`. Derived, never set."""
        return self.status is TaStatus.AUTHENTICATED


def _usable_ta(records: Sequence[TlsaRecord], strength: Sequence[int]) -> tuple[TlsaRecord, ...]:
    usable = [record for record in records if unusable_reason(record) is None]
    return tuple(r for r in agile_subset(usable, strength) if r.usage == USAGE_DANE_TA)


def _absent_full_certificates(
    ta_records: Sequence[TlsaRecord], chain: Sequence[bytes]
) -> tuple[TlsaRecord, ...]:
    presented = {bytes(c) for c in chain}
    return tuple(
        r
        for r in ta_records
        if (r.selector, r.matching) == (SELECTOR_CERT, MATCH_FULL) and r.data not in presented
    )


def dane_ta_candidates(
    records: Sequence[TlsaRecord],
    chain: Sequence[bytes],
    *,
    strength: Sequence[int] = DEFAULT_STRENGTH,
) -> bool:
    """Whether any DANE-TA(2) route to authentication exists for this chain, before any walk.

    True when a usable usage-2 record matches a presented certificate, when a usable "2 0 0" record holds a
    certificate that was not presented (RFC7671§5.2.2¶5), or when nothing in the chain matches any record and a
    usable "2 1 0" record exists (RFC7671§5.2.3¶10).
    """
    ta_records = _usable_ta(records, strength)
    if not ta_records or not chain:
        return False
    match = match_chain(records, chain, strength=strength)
    if any(r.usage == USAGE_DANE_TA for r, _ in match.matched):
        return True
    if _absent_full_certificates(ta_records, chain):
        return True
    return not match.matched and any(
        (r.selector, r.matching) == (SELECTOR_SPKI, MATCH_FULL) for r in ta_records
    )


def bare_key_anchor(spki: bytes, issuer: asn1core.Name) -> TrustAnchor:
    """A `TrustAnchor` from a "2 1 0" record's SubjectPublicKeyInfo and the name to give it (RFC7671§5.2.3¶2-6).

    Items 2-4 of RFC 5280 §6.1.1(d) "are precisely the contents of the subjectPublicKeyInfo"; the issuer name is
    supplied by the caller. Raises `asn1core.Asn1Error` or `ValueError` for an SPKI that cannot be read.
    """
    node, end = asn1core.decode(spki, der=True)
    if end != len(spki) or len(node.children) != 2:
        raise ValueError("the record data is not one SubjectPublicKeyInfo")
    algorithm = parse_algorithm_identifier(node.children[0])
    bits = node.children[1].payload
    if not bits or bits[0] != 0:
        raise ValueError("the subjectPublicKey BIT STRING is empty or not whole octets")
    parameters = algorithm.parameters
    parameter_bytes = None if parameters is None or algorithm.parameters_null else parameters.raw
    return TrustAnchor(
        issuer=issuer,
        algorithm=algorithm.dotted,
        public_key=bytes(bits[1:]),
        parameters=parameter_bytes,
        spki=bytes(spki),
        certificate=None,
        tbs=None,
        self_issued=False,
        self_signed=False,
    )


def _walk(
    source: TaSource,
    record: TlsaRecord,
    anchor: TrustAnchor,
    leaf: bytes,
    intermediates: Sequence[bytes],
    at: datetime.datetime,
    inputs: PathInputs,
    references: Sequence[ReferenceIdentifier],
    position: int | None,
) -> TaAttempt:
    result = validate(leaf, [anchor], at, inputs, intermediates=intermediates)
    checked = result.revocation_checked
    if not result.valid:
        failure = result.failure
        why = (
            f"RFC 5280 {failure.step}: {failure.detail}"
            if failure is not None
            else "the path did not validate"
        )
        status = TaStatus.UNSUPPORTED if result.status == "unsupported" else TaStatus.REJECTED
        return TaAttempt(source, record, status, why, position, result, None, checked)
    return _names(source, record, leaf, references, position, result, checked)


def _names(
    source: TaSource,
    record: TlsaRecord,
    leaf: bytes,
    references: Sequence[ReferenceIdentifier],
    position: int | None,
    result: PathResult | None,
    checked: bool,
) -> TaAttempt:
    try:
        identity = verify_reference_identifiers(leaf, references)
    except PkixError as exc:
        return TaAttempt(
            source, record, TaStatus.REJECTED, f"leaf unreadable: {exc}", position, result
        )
    if not identity.matched:
        return TaAttempt(
            source,
            record,
            TaStatus.REJECTED,
            f"leaf name check failed (RFC7671§10.2¶3): {identity.reason}",
            position,
            result,
            identity,
            checked,
        )
    return TaAttempt(
        source,
        record,
        TaStatus.AUTHENTICATED,
        f"path to the {source.value} anchor validates and the leaf names {identity.reference}",
        position,
        result,
        identity,
        checked,
    )


def validate_dane_ta(
    records: Sequence[TlsaRecord],
    chain: Sequence[bytes],
    at: datetime.datetime,
    references: ReferenceIds | Sequence[ReferenceIdentifier],
    *,
    strength: Sequence[int] = DEFAULT_STRENGTH,
    revocation: RevocationChecker | None = None,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> DaneTaResult:
    """Authenticate `chain` (DER, leaf first) with the DANE-TA(2) records of a *secure* RRset.

    `records` may hold every usage; only usable usage-2 records, after digest agility (RFC7671§9), are anchors.
    `references` are the reference identifiers, primary first (`danenames`). `at` must be timezone-aware. The
    first anchor that yields a valid path and a matching leaf name authenticates; the order is presented
    certificates nearest the leaf first, then "2 0 0" certificates found only in DNS, then the topmost fallback.
    """
    if at.tzinfo is None:
        raise ValueError("`at` must be timezone-aware (this module reads no clock)")
    if isinstance(references, ReferenceIds):
        if not references.dane_applies:
            return DaneTaResult(
                TaStatus.NO_CANDIDATE, "DANE does not apply: " + "; ".join(references.notes)
            )
        refs: Sequence[ReferenceIdentifier] = references.references
    else:
        refs = tuple(references)
    if not refs:
        raise ValueError("DANE-TA(2) needs at least one reference identifier (RFC7671§10.2¶3)")
    ta_records = _usable_ta(records, strength)
    if not ta_records or not chain:
        return DaneTaResult(TaStatus.NO_CANDIDATE, "no usable DANE-TA(2) record, or no chain")
    leaf = bytes(chain[0])
    inputs = PathInputs(
        signature_policy=policy,
        revocation=revocation,
        allow_unchecked_revocation=revocation is None,
    )
    attempts: list[TaAttempt] = []
    match = match_chain(records, chain, strength=strength)
    seen_positions: set[int] = set()
    for record, position in trust_anchor_matches(match, chain).anchors:
        if record.usage != USAGE_DANE_TA or position in seen_positions:
            continue
        seen_positions.add(position)
        if position == 0:
            # RFC7671§5.2¶1: the record is the server certificate; the anchor needs no path (RFC 5280 §6.1.1).
            attempts.append(_names(TaSource.PRESENTED, record, leaf, refs, 0, None, False))
        else:
            try:
                anchor = load_anchor(bytes(chain[position]))
            except (PkixError, ValueError, asn1core.Asn1Error) as exc:
                attempts.append(
                    TaAttempt(
                        TaSource.PRESENTED,
                        record,
                        TaStatus.UNSUPPORTED,
                        f"the matched certificate cannot be an anchor: {exc}",
                        position,
                    )
                )
                continue
            attempts.append(
                _walk(
                    TaSource.PRESENTED,
                    record,
                    anchor,
                    leaf,
                    [bytes(c) for c in chain[1:position]],
                    at,
                    inputs,
                    refs,
                    position,
                )
            )
        if attempts[-1].status is TaStatus.AUTHENTICATED:
            return DaneTaResult(TaStatus.AUTHENTICATED, attempts[-1].detail, tuple(attempts))
    for record in _absent_full_certificates(ta_records, chain):
        try:
            anchor = load_anchor(record.data)
        except (PkixError, ValueError, asn1core.Asn1Error) as exc:
            attempts.append(
                TaAttempt(
                    TaSource.DNS_FULL_CERTIFICATE,
                    record,
                    TaStatus.REJECTED,
                    f'the "2 0 0" record does not hold a readable certificate: {exc}',
                )
            )
            continue
        attempt = _walk(
            TaSource.DNS_FULL_CERTIFICATE,
            record,
            anchor,
            leaf,
            [bytes(c) for c in chain[1:]],
            at,
            inputs,
            refs,
            None,
        )
        attempts.append(attempt)
        if attempt.status is TaStatus.AUTHENTICATED:
            return DaneTaResult(TaStatus.AUTHENTICATED, attempt.detail, tuple(attempts))
    if not match.matched:
        top = topmost_signed_by(records, chain, at, strength=strength, policy=policy)
        if top.status is TopmostStatus.SIGNED and top.record is not None:
            try:
                issuer = asn1core.parse_certificate(bytes(chain[-1])).issuer
                anchor = bare_key_anchor(top.record.data, issuer)
            except (asn1core.Asn1Error, ValueError) as exc:
                attempts.append(
                    TaAttempt(
                        TaSource.TOPMOST_SIGNED_BY,
                        top.record,
                        TaStatus.UNSUPPORTED,
                        f"cannot build the bare-key anchor: {exc}",
                    )
                )
            else:
                attempt = _walk(
                    TaSource.TOPMOST_SIGNED_BY,
                    top.record,
                    anchor,
                    leaf,
                    [bytes(c) for c in chain[1:]],
                    at,
                    inputs,
                    refs,
                    None,
                )
                attempts.append(attempt)
                if attempt.status is TaStatus.AUTHENTICATED:
                    return DaneTaResult(TaStatus.AUTHENTICATED, attempt.detail, tuple(attempts))
        elif top.status is not TopmostStatus.NOT_APPLICABLE:
            status = (
                TaStatus.UNSUPPORTED
                if top.status is TopmostStatus.UNSUPPORTED
                else TaStatus.REJECTED
            )
            fallback = next(
                r for r in ta_records if (r.selector, r.matching) == (SELECTOR_SPKI, MATCH_FULL)
            )
            attempts.append(
                TaAttempt(
                    TaSource.TOPMOST_SIGNED_BY,
                    fallback,
                    status,
                    f"topmost-signed-by (RFC7671§5.2.3¶10): {top.status.value}: {top.detail}",
                )
            )
    if not attempts:
        return DaneTaResult(
            TaStatus.NO_CANDIDATE, "no DANE-TA(2) record offers an anchor for this chain"
        )
    if any(a.status is TaStatus.UNSUPPORTED for a in attempts):
        status = TaStatus.UNSUPPORTED
    else:
        status = TaStatus.REJECTED
    return DaneTaResult(
        status, "; ".join(f"{a.source.value}: {a.detail}" for a in attempts), tuple(attempts)
    )
