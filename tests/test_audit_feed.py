"""Audit findings reach `states.assess` only as the `PathOutcome` input it already accepts.

Signed misbehaviour (RFC9162§8.3¶5) - an STH Frequency Count breach (RFC9162§4.10¶1), an MMD violation
(RFC9162§8.3¶7, §11.3¶2) - becomes an incident, which `assess` turns into DIVERGENT with a freeze. An availability
finding (RFC9162§8.2¶6) is not signed evidence and is carried beside the state as an alert.
"""

from __future__ import annotations

import datetime
from dataclasses import replace
from pathlib import Path

from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from ctspy import merkle
from test_mmd_audit import MMD, MMD_MS, SCT_TIME, Log, attempt, filler, issue

from certledger import HeadStore, KeyRing, PathOutcome, State, TrustClass, assess
from certledger.auditfeed import assess_with_audits, feed
from certledger.availability import AvailabilityAudit, FailureClass, Outstanding
from certledger.frequency import audit_frequency
from certledger.heads import HeadRecord
from certledger.logparams import LogParameters, Verdict
from certledger.mmdaudit import MmdOutcome, audit_mmd
from certledger.sctinclusion import embedded_scts
from certledger.sthaudit import audit_freshness

ORIGIN = "https://ct.test.local/"
NOW = datetime.datetime(2026, 11, 14, 12, tzinfo=datetime.UTC)
T0 = 1_790_000_000_000


def two_class_pass(head: HeadRecord) -> tuple[PathOutcome, ...]:
    return (
        PathOutcome("p-local", TrustClass.LOCAL, head=head, receipt=head.receipt),
        PathOutcome("p-hosted", TrustClass.HOSTED, head=head, receipt=head.receipt),
    )


def resigned_log(tmp_path: Path) -> tuple[HeadStore, bytes, LogParameters]:
    """A log that signed the same tree twice inside one MMD while declaring one STH per MMD."""
    private, spki, log_id = ephemeral_log()
    ring = KeyRing.load(write_pins(tmp_path, [("Test Log", ORIGIN, spki)]))
    store = HeadStore()
    root = merkle.tree_hash(filler(4))
    for offset in (0, 60_000):
        sth = sign_v1_head(private, T0 + offset, 4, root)
        store.accept(sth, ring, origin=ORIGIN, receipt=a_receipt("p-local"))
    params = LogParameters(
        origin=ORIGIN, log_id=log_id, mmd=datetime.timedelta(hours=24), sth_frequency_count=1
    )
    return store, log_id, params


def test_a_signed_misbehaviour_finding_freezes_publication_through_assess(tmp_path: Path) -> None:
    store, log_id, params = resigned_log(tmp_path)
    head = store.current(log_id)
    outcomes = two_class_pass(head)
    assert assess(log_id, ORIGIN, outcomes, now=NOW).state is State.VERIFIED

    frequency = audit_frequency(store.history(log_id), params)
    assert frequency.verdict is Verdict.VIOLATED

    audited = assess_with_audits(log_id, ORIGIN, outcomes, [frequency], now=NOW)
    observation = audited.observation
    assert observation.state is State.DIVERGENT
    assert observation.frozen
    assert not observation.publishable
    assert observation.alert
    assert not observation.supports_absence
    (incident,) = [o for o in observation.outcomes if o.incident is not None]
    assert incident.path_id.startswith("audit:sth-frequency:")
    assert incident.receipt is not None
    assert "RFC9162§4.10¶1" in (incident.incident or "")
    # The pass's own paths stay in the record, and the accepted head is still the observation's head.
    assert observation.head == head

    # A freeze outlives the next good pass: only a HumanDecision clears it.
    later = assess(log_id, ORIGIN, outcomes, freeze=observation.freeze, now=NOW)
    assert later.state is State.VERIFIED
    assert later.frozen
    assert not later.publishable


def test_an_mmd_violation_freezes_publication_through_assess(tmp_path: Path) -> None:
    log = Log(tmp_path, mmd=MMD)
    final, issuer, _ = issue(log)
    leaves = filler(10)
    log.accept(leaves, SCT_TIME + MMD_MS + 1)
    (sct,) = embedded_scts(final)
    mmd = audit_mmd(
        sct,
        final,
        issuer,
        log.ring,
        log.params,
        log.store,
        attempt(5, merkle.inclusion_path(5, leaves)),
    )
    assert mmd.outcome is MmdOutcome.VIOLATION

    head = log.store.current(log.log_id)
    audited = assess_with_audits(log.log_id, ORIGIN, two_class_pass(head), [mmd], now=NOW)
    assert audited.observation.state is State.DIVERGENT
    assert audited.observation.frozen
    assert "MMD violation" in audited.observation.reason


def test_an_availability_finding_alone_leaves_the_state_unchanged(tmp_path: Path) -> None:
    store, log_id, _ = resigned_log(tmp_path)
    head = store.current(log_id)
    outcomes = two_class_pass(head)
    withheld = Outstanding(
        log_id=log_id,
        start=2,
        end=4,
        first_seen=NOW - datetime.timedelta(days=3),
        last_seen=NOW,
        failure=FailureClass.TRANSIENT,
        status=503,
        receipts=(replace(a_receipt("p-local"), status=503),),
    )
    availability = AvailabilityAudit(
        Verdict.VIOLATED, findings=(withheld,), period=datetime.timedelta(hours=24)
    )

    baseline = assess(log_id, ORIGIN, outcomes, now=NOW)
    audited = assess_with_audits(log_id, ORIGIN, outcomes, [availability], now=NOW)

    assert audited.observation.state is baseline.state is State.VERIFIED
    assert audited.observation.publishable
    assert audited.observation.freeze is None
    assert audited.observation.outcomes == outcomes
    (alert,) = audited.alerts
    assert alert.kind == "availability"
    assert alert.receipts[0].status == 503
    assert audited.alert
    assert not audited.observation.alert


def test_stale_service_is_an_alert_and_unknown_audits_are_unaudited(tmp_path: Path) -> None:
    store, log_id, params = resigned_log(tmp_path)
    head = store.current(log_id)
    late = audit_freshness(
        head,
        params,
        now=datetime.datetime.fromtimestamp(head.timestamp / 1000, datetime.UTC)
        + datetime.timedelta(days=2),
    )
    assert late.verdict is Verdict.VIOLATED
    unrecorded = audit_frequency(store.history(log_id), replace(params, sth_frequency_count=None))

    fed = feed([late, unrecorded])
    assert fed.incidents == ()
    assert [alert.kind for alert in fed.alerts] == ["freshness"]
    assert any("sth_frequency_count" in why for why in fed.unaudited)
    audited = assess_with_audits(log_id, ORIGIN, two_class_pass(head), [late, unrecorded], now=NOW)
    assert audited.observation.state is State.VERIFIED
