"""`cl.dane`, the offline half: the DNSSEC gate in front of the TLSA matcher, and what it hands `states.assess`.

`dane.py` answers "does this association select that certificate" and refuses to know about DNS. This module is
the step before and after it: it takes the DNSSEC security status of the TLSA RRset **as data** (the lookup and
the validation are `namespy`'s, and the trust anchor they rest on is still an open owner decision), runs the
records through `dane.match_chain` only when that status allows it, and turns the answer into one bit of
evidence on a `states.PathOutcome`: whether this path's endpoint was authenticated. It never produces a
`State`: `assess` reads the outcome and decides, which is the only way a state is made (certledger/AGENTS.md).

The rules, read through the primarysource `rfc_*` tools on 2026-11-14:

- **The four statuses** are RFC 4035 section 4.3 paragraphs 2-5: secure, insecure, bogus, indeterminate.
  `DnssecStatus` uses the same lowercase values as `namespy.validate.SecurityStatus`, so
  `DnssecStatus(verdict.status.value)` converts without this package importing `namespy`.
- **The status decides first.** RFC 6698 section 4.1 paragraph 2: usability "MUST be based on the DNSSEC
  validation state". Paragraph 3: a secure RRset MUST be used. Paragraph 4: bogus "MUST cause TLS not to be
  started" or the connection to be aborted, so for a bogus RRset no record is read at all. Paragraph 5:
  indeterminate or insecure "MUST be considered unusable". RFC 8749 section 4.1.2.1 paragraph 3 removes DLV from
  the DNSSEC "certificates" RFC 6698 names, so a "secure" that rested on DLV is not secure; that is the
  validator's to enforce, and the caller must not hand such a status in.
- **Zero usable associations versus none matching** stays two answers (`dane.Outcome`, RFC 6698 section 4.1
  paragraph 9): no usable records means TLS would proceed without TLSA input; usable records of which none
  matches means the handshake MUST be aborted. That second case is the impostor.
- **What authenticates by itself.** RFC 7671 section 4 paragraph 1: with DANE-TA(2) and DANE-EE(3) "no
  preconfigured CA TAs are required"; section 5.1 paragraph 2: with DANE-EE(3), authentication "involves simply
  checking that the server's leaf certificate matches the TLSA record", and the server "MUST be considered
  authenticated" even when no name in the certificate matches; section 5.1 paragraph 4: its expiry "MUST be
  ignored". So a secure DANE-EE(3) match is the one answer this module can turn into `authenticated`. A
  DANE-TA(2) match still needs path validation and the leaf name check (section 5.2 paragraph 5), and PKIX-TA(0)
  and PKIX-EE(1) still need a trusted CA (section 4 paragraph 1), which is the anchor decision: those answers are
  `PATH_VALIDATION_PENDING`, kept apart from a miss and never counted as authentication.

**Resolved since (2026-11-14, `cl.dane-ta-path`, `cl.dane-ta-full-absent`, `cl.dnssec-bind`).** Given a time `at`
and reference identifiers (`danenames`), a DANE-TA(2) route is walked by `danepath.validate_dane_ta`: path validation
to the matched anchor, the leaf name check (RFC7671§10.2¶3) and the topmost-signed-by fallback (RFC7671§5.2.3¶10).
A "DANE-TA(2) Cert(0) Full(0)" certificate absent from the handshake is a candidate anchor (RFC7671§5.2.2¶5), so
a conformant server that omits it is no longer answered with NO_MATCH, the impostor's answer.
`PATH_VALIDATION_PENDING` now means only that the caller withheld `at` or the identifiers. PKIX-TA(0) and
PKIX-EE(1) need a PKIX trust store certledger does not keep (no ambient trust): they answer
`PKIX_TRUST_STORE_REQUIRED` and never fall back to anything else. The status may be a `dnssecbind.BoundStatus`,
which carries the owner name it covers; with `tlsa_owner` given, a status bound to another owner name, or to
another type, opens nothing (RFC4035§4.3: each status describes one RRset; RFC7673§3.1¶3: the whole alias chain).

What certledger adds to the RFCs, and why it is stricter: RFC 6698 lets a client with no usable TLSA input carry
on with ordinary TLS. Trust model invariant 7 ("Never silently downgrade") says failing DNSSEC validation, or
TLSA being absent, "moves data to `UNAUTHENTICATED`". So every answer except `AUTHENTICATED` sets
`authenticated=False` on the path, an insecure RRset never authenticates anything, and none of them is a
failure or a log line: the path answered, and `assess` caps what it may say (`UNAUTHENTICATED` when every path
that answered is in that position, which is unpublishable and not public).
"""

from __future__ import annotations

import datetime
import enum
from collections.abc import Sequence
from dataclasses import dataclass, replace

import sigwire.verify
from pkix.identity import ReferenceIdentifier
from pkix.revocation import RevocationChecker

from .dane import (
    DEFAULT_STRENGTH,
    USAGE_DANE_EE,
    USAGE_PKIX_EE,
    USAGE_PKIX_TA,
    ChainMatch,
    Outcome,
    TlsaRecord,
    match_chain,
)
from .danenames import ReferenceIds
from .danepath import DaneTaResult, TaStatus, dane_ta_candidates, validate_dane_ta
from .dnssecbind import BoundStatus, DnssecStatus
from .states import PathOutcome

__all__ = [
    "DaneVerdict",
    "DnssecStatus",
    "GateStatus",
    "dane_gate",
]


class GateStatus(enum.StrEnum):
    """What the gate found. Only `AUTHENTICATED` authenticates; the others are kept apart because they mean
    different things to a reader, not because any of them is better than another."""

    #: Secure RRset and a DANE-EE(3) association selects the presented end-entity certificate.
    AUTHENTICATED = "authenticated"
    #: RFC 6698 section 4.1 paragraph 4: TLS must not proceed. No record was read.
    BOGUS = "bogus"
    #: RFC 6698 section 4.1 paragraph 5: an insecure or indeterminate RRset is unusable. No record was read.
    UNUSABLE_RRSET = "unusable-rrset"
    #: Secure RRset, but every association in it is unusable (section 4.1 paragraph 9, first sentence).
    NO_USABLE_RECORDS = "no-usable-records"
    #: Secure RRset, usable associations, none selects the presented chain: the impostor (paragraph 9).
    NO_MATCH = "no-match"
    #: A DANE-TA(2) route exists but the caller gave no time or no reference identifiers to walk it with.
    PATH_VALIDATION_PENDING = "path-validation-pending"
    #: A DANE-TA(2) route was walked and failed: the path, or the leaf name check (RFC7671§10.2¶3).
    DANE_TA_REJECTED = "dane-ta-rejected"
    #: A DANE-TA(2) route was walked and pkix could not decide: unknown, never "forged".
    DANE_TA_UNSUPPORTED = "dane-ta-unsupported"
    #: Only PKIX-TA(0) or PKIX-EE(1) matched; they need a PKIX trust store, which certledger does not keep.
    PKIX_TRUST_STORE_REQUIRED = "pkix-trust-store-required"
    #: The status handed in was bound to another owner name or type than the TLSA RRset asked for.
    UNBOUND_STATUS = "unbound-status"


@dataclass(frozen=True, slots=True)
class DaneVerdict:
    """The gate's answer for one endpoint, with the evidence. `match` is None when no record was read."""

    status: GateStatus
    dnssec: DnssecStatus
    detail: str
    match: ChainMatch | None = None
    path: DaneTaResult | None = None

    @property
    def authenticated(self) -> bool:
        """True only for `AUTHENTICATED`. Derived, never set."""
        return self.status is GateStatus.AUTHENTICATED

    def apply(self, outcome: PathOutcome) -> PathOutcome:
        """The path outcome with this verdict folded in, for `states.assess` to weigh.

        The gate can only take authentication away: a path already marked unauthenticated stays so whatever DANE
        says, and every verdict but `AUTHENTICATED` clears the bit. Nothing else on the outcome changes, so a
        failure, an incident or a head stays exactly as the path reported it.
        """
        return replace(outcome, authenticated=outcome.authenticated and self.authenticated)


def dane_gate(
    dnssec: DnssecStatus | str | BoundStatus,
    records: Sequence[TlsaRecord],
    chain: Sequence[bytes],
    *,
    strength: Sequence[int] = DEFAULT_STRENGTH,
    tlsa_owner: str | None = None,
    at: datetime.datetime | None = None,
    references: ReferenceIds | Sequence[ReferenceIdentifier] | None = None,
    revocation: RevocationChecker | None = None,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> DaneVerdict:
    """Decide whether a TLSA RRset with security status `dnssec` authenticates `chain` (DER, end-entity first).

    `dnssec` is the validator's status for the RRset `records` came from: a `dnssecbind.BoundStatus`, or a bare
    string or `DnssecStatus`, which is the caller's assertion that it covers this RRset. A string must be one of
    the four values; anything else raises `ValueError` rather than being read as some status. With `tlsa_owner`
    given, a `BoundStatus` for another owner name or another type is `UNBOUND_STATUS` and no record is read. The
    records are read only for a secure RRset (RFC 6698 section 4.1 paragraphs 3-5). `at` and `references` let a
    DANE-TA(2) route be walked (`danepath.validate_dane_ta`); without them it stays `PATH_VALIDATION_PENDING`.
    """
    if isinstance(dnssec, BoundStatus):
        status = dnssec.status
        if tlsa_owner is not None and not dnssec.covers(tlsa_owner, "TLSA"):
            return DaneVerdict(
                GateStatus.UNBOUND_STATUS,
                status,
                f"the {dnssec.rtype} status handed in covers {dnssec.owner}, not TLSA at {tlsa_owner}: "
                "a verdict about another RRset says nothing about this one (RFC4035§4.3)",
            )
    else:
        status = DnssecStatus(dnssec)
    if status is DnssecStatus.BOGUS:
        return DaneVerdict(
            GateStatus.BOGUS,
            status,
            "the TLSA RRset is bogus: TLS must not proceed (RFC 6698 section 4.1 paragraph 4)",
        )
    if status is not DnssecStatus.SECURE:
        return DaneVerdict(
            GateStatus.UNUSABLE_RRSET,
            status,
            f"the TLSA RRset is {status.value} and therefore unusable (RFC 6698 section 4.1 paragraph 5); "
            "an RRset that is not secure authenticates nothing",
        )
    result = match_chain(records, chain, strength=strength)
    if result.outcome is Outcome.NO_USABLE_RECORDS:
        return DaneVerdict(
            GateStatus.NO_USABLE_RECORDS,
            status,
            f"secure RRset with no usable association ({len(result.unusable)} unusable)",
            result,
        )
    if any(record.usage == USAGE_DANE_EE for record, _ in result.matched):
        return DaneVerdict(
            GateStatus.AUTHENTICATED,
            status,
            "secure RRset and a DANE-EE(3) association matches the end-entity certificate "
            "(RFC 7671 section 5.1 paragraph 2)",
            result,
        )
    pkix_usages = sorted(
        {r.usage for r, _ in result.matched if r.usage in (USAGE_PKIX_TA, USAGE_PKIX_EE)}
    )
    pkix_note = (
        f"; usage(s) {pkix_usages} also matched and need a PKIX trust store certledger does not keep"
        if pkix_usages
        else ""
    )
    if dane_ta_candidates(records, chain, strength=strength):
        if at is None or references is None:
            return DaneVerdict(
                GateStatus.PATH_VALIDATION_PENDING,
                status,
                "a DANE-TA(2) route exists, but no time or no reference identifiers were given to walk it "
                "(RFC7671§5.2¶5, §10.2¶3)" + pkix_note,
                result,
            )
        path = validate_dane_ta(
            records,
            chain,
            at,
            references,
            strength=strength,
            revocation=revocation,
            policy=policy,
        )
        if path.status is TaStatus.AUTHENTICATED:
            return DaneVerdict(
                GateStatus.AUTHENTICATED,
                status,
                f"secure RRset and a validated DANE-TA(2) path: {path.detail}",
                result,
                path,
            )
        if path.status is not TaStatus.NO_CANDIDATE:
            gate = (
                GateStatus.DANE_TA_UNSUPPORTED
                if path.status is TaStatus.UNSUPPORTED
                else GateStatus.DANE_TA_REJECTED
            )
            return DaneVerdict(gate, status, path.detail + pkix_note, result, path)
    if pkix_usages:
        return DaneVerdict(
            GateStatus.PKIX_TRUST_STORE_REQUIRED,
            status,
            f"matched only by usage(s) {pkix_usages}, which need path validation to a PKIX trust anchor "
            "(RFC 7671 section 4 paragraph 1); certledger keeps no PKIX trust store, so they never "
            "authenticate here and nothing falls back in their place",
            result,
        )
    return DaneVerdict(
        GateStatus.NO_MATCH,
        status,
        "secure RRset with usable associations, none of which selects the presented chain and no "
        "DANE-TA(2) anchor validates it: the handshake must be aborted (RFC 6698 section 4.1 paragraph 9)",
        result,
    )
