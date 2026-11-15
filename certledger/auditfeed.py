"""Audit findings into the state machine, through the one input `states.assess` already accepts.

`states.assess` is the only producer of a state, and a `PathOutcome` whose `incident` is set already leads to
DIVERGENT with a freeze that outlives every later good pass until a `HumanDecision` clears it. So nothing here
sets a state; `feed` turns findings into `PathOutcome`s and `assess_with_audits` hands them to `assess`.

**Signed misbehaviour becomes an incident.** RFC9162§8.3¶5: when an audit fails "the auditor is in possession of
signed proof of the log's misbehavior". The findings that are such proof, each over heads the pinned key signed:

- `sthaudit.audit_leaves` and `audit_progression` (RFC9162§4.10¶5);
- `frequency.audit_frequency` (RFC9162§4.10¶1, §11.3¶3);
- `frozen.audit_frozen` (RFC9162§4.13¶2);
- `mmdaudit.audit_mmd` VIOLATION (RFC9162§8.3¶7, §11.3¶2).

Each becomes one extra `PathOutcome` with `path_id` "audit:<kind>:<path of the evidence>", the trust class of
the receipt that produced the evidence, that receipt, no head and the finding as `incident`. A separate outcome
rather than an edit of the path that served the head, because the findings often concern heads from earlier
passes, and because the head itself was accepted genuinely: its path's own evidence stays in the record.

**Everything else is an alert beside the state, never the state.** `availability` findings are our record of the
log's failures to answer (RFC9162§8.2¶6), and `audit_freshness` (RFC9162§4.10¶1) is about service at a moment;
neither is signed evidence, so neither may freeze a log. An UNKNOWN audit is listed as unaudited, which is not
the same as holding (I8).
"""

from __future__ import annotations

import datetime
from collections.abc import Iterable
from dataclasses import dataclass

from .availability import AvailabilityAudit
from .frequency import FrequencyAudit
from .frozen import FrozenAudit
from .heads import HeadRecord
from .logparams import Verdict
from .mmdaudit import MmdAudit, MmdOutcome
from .path import TrustClass
from .receipt import Receipt
from .states import Freeze, LogObservation, PathOutcome, assess
from .sthaudit import TimestampAudit, TimestampRule

__all__ = ["AuditAlert", "AuditFeed", "AuditedObservation", "assess_with_audits", "feed"]

Audit = TimestampAudit | FrequencyAudit | FrozenAudit | MmdAudit | AvailabilityAudit


@dataclass(frozen=True, slots=True)
class AuditAlert:
    """A finding a human should hear about that does not, by itself, say the log misbehaved."""

    kind: str
    detail: str
    receipts: tuple[Receipt, ...] = ()


@dataclass(frozen=True, slots=True)
class AuditFeed:
    """What the audits contribute to one pass: incident outcomes for `assess`, alerts and gaps beside it."""

    incidents: tuple[PathOutcome, ...]
    alerts: tuple[AuditAlert, ...]
    unaudited: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AuditedObservation:
    """`assess`'s observation and the alerts that sit beside its state without setting it."""

    observation: LogObservation
    alerts: tuple[AuditAlert, ...]
    unaudited: tuple[str, ...]

    @property
    def alert(self) -> bool:
        return self.observation.alert or bool(self.alerts)


def feed(audits: Iterable[Audit]) -> AuditFeed:
    """Sort audit results into incidents (signed misbehaviour) and alerts (everything else)."""
    incidents: list[PathOutcome] = []
    alerts: list[AuditAlert] = []
    unaudited: list[str] = []
    for audit in audits:
        if isinstance(audit, MmdAudit):
            if audit.outcome is MmdOutcome.VIOLATION and audit.evidence is not None:
                evidence = audit.evidence
                incidents.append(
                    _incident(
                        "mmd",
                        evidence.attempt.receipt,
                        f"MMD violation: {evidence.summary()} [signed head: "
                        f"{evidence.head.receipt.path_id}:{evidence.head.receipt.response_sha256}]",
                    )
                )
            elif audit.outcome is MmdOutcome.UNKNOWN:
                unaudited.append(f"mmd: {audit.reason}")
            continue
        if isinstance(audit, AvailabilityAudit):
            for outstanding in audit.findings:
                alerts.append(
                    AuditAlert("availability", outstanding.summary(), outstanding.receipts)
                )
            unaudited.extend(f"availability: {why}" for why in audit.unknown)
            continue
        if isinstance(audit, TimestampAudit):
            for finding in audit.findings:
                if finding.rule is TimestampRule.OLDER_THAN_MMD:
                    alerts.append(AuditAlert("freshness", finding.detail, _receipts(finding.heads)))
                else:
                    incidents.append(
                        _from_heads(
                            "sth-timestamp", finding.heads, f"{finding.rule}: {finding.detail}"
                        )
                    )
            unaudited.extend(f"sth-timestamp: {why}" for why in audit.unknown)
            continue
        if isinstance(audit, FrequencyAudit):
            for frequent in audit.findings:
                incidents.append(_from_heads("sth-frequency", frequent.heads, frequent.summary()))
        else:
            for frozen in audit.findings:
                incidents.append(_from_heads("final-sth", (frozen.head,), frozen.detail))
        if audit.verdict is Verdict.UNKNOWN:
            unaudited.extend(audit.unknown)
    return AuditFeed(tuple(incidents), tuple(alerts), tuple(unaudited))


def assess_with_audits(
    log_id: bytes,
    origin: str,
    outcomes: tuple[PathOutcome, ...],
    audits: Iterable[Audit],
    *,
    previous: HeadRecord | None = None,
    freeze: Freeze | None = None,
    now: datetime.datetime | None = None,
) -> AuditedObservation:
    """`assess` over the pass's outcomes plus the audits' incident outcomes; alerts carried beside it."""
    fed = feed(audits)
    observation = assess(
        log_id,
        origin,
        outcomes + fed.incidents,
        previous=previous,
        freeze=freeze,
        now=now,
    )
    return AuditedObservation(observation, fed.alerts, fed.unaudited)


def _receipts(heads: tuple[HeadRecord, ...]) -> tuple[Receipt, ...]:
    return tuple(head.receipt for head in heads)


def _from_heads(kind: str, heads: tuple[HeadRecord, ...], detail: str) -> PathOutcome:
    # The newest head is the one the log signed in breach; its receipt locates the evidence.
    latest = max(heads, key=lambda head: (head.timestamp, head.tree_size))
    proof = ", ".join(f"{head.receipt.path_id}:{head.receipt.response_sha256}" for head in heads)
    return _incident(kind, latest.receipt, f"{detail} [signed heads: {proof}]")


def _incident(kind: str, receipt: Receipt, detail: str) -> PathOutcome:
    # The class only matters to outcomes `assess` believes, and an outcome with an incident never is; an
    # unrecognised class string therefore cannot raise or lower corroboration, it only labels the outcome.
    try:
        trust_class = TrustClass(receipt.trust_class)
    except ValueError:
        trust_class = TrustClass.LOCAL
    return PathOutcome(
        path_id=f"audit:{kind}:{receipt.path_id}",
        trust_class=trust_class,
        receipt=receipt,
        incident=detail,
    )
