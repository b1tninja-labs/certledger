"""`cl.entry-availability`: entries a log keeps failing to serve become a finding once the wait is long enough.

RFC 9162 section 8.2 paragraph 6 step 3: new entries that "remain unavailable for an extended period" should be
viewed as misbehaviour; section 5 paragraphs 12-13 separate 500/503 (transient) from 4xx (a problem with the
request). `walk.py` records both as `UNREACHABLE`; the tracker keeps them apart from the receipt and keeps each
range's first-seen time across walks.
"""

from __future__ import annotations

import dataclasses
import datetime

import pytest
from _support import a_receipt

from certledger import EntryRecord, EntryStore, Gap, GapState, HeadRecord, LogWalk, WalkReport
from certledger.availability import AvailabilityTracker, FailureClass, classify
from certledger.logparams import LogParameters, Verdict
from certledger.path import Exchange

LOG = b"\x01" * 32
ORIGIN = "https://log.test"
T = datetime.datetime(2026, 11, 14, tzinfo=datetime.UTC)
DAY = datetime.timedelta(days=1)
PARAMS = LogParameters(origin=ORIGIN, log_id=LOG, mmd=DAY)


def gap(start: int, end: int, status: int | None, state: GapState = GapState.UNREACHABLE) -> Gap:
    receipt = dataclasses.replace(a_receipt("p-walk"), status=status)
    return Gap(start, end, state, "injected", receipt)


def report(*gaps: Gap, size: int = 10) -> WalkReport:
    return WalkReport(
        log_id=LOG,
        origin=ORIGIN,
        tree_size=size,
        entries=0,
        requests=1,
        response_bytes=0,
        page_cap=None,
        gaps=gaps,
        root_hash=None,
        head_root=b"\x00" * 32,
    )


def hold(store: EntryStore, *indices: int) -> None:
    for index in indices:
        store.add(
            EntryRecord.from_bytes(
                log_id=LOG,
                index=index,
                leaf_input=f"leaf {index}".encode(),
                extra_data=b"",
                receipt=a_receipt(),
            )
        )


def test_a_gap_older_than_mmd_becomes_a_finding() -> None:
    """A range unread at the first walk and still unread a full MMD later is the §8.2¶6 finding."""
    tracker = AvailabilityTracker()
    store = EntryStore()
    tracker.observe(report(gap(4, 8, 503)), store, at=T)
    assert tracker.audit(LOG, now=T + DAY / 2, params=PARAMS).verdict is Verdict.HOLDS

    tracker.observe(report(gap(4, 8, 503)), store, at=T + DAY)
    audit = tracker.audit(LOG, now=T + DAY, params=PARAMS)
    assert audit.verdict is Verdict.VIOLATED
    assert audit.period == DAY, "the period defaults to the log's MMD"
    (late,) = audit.findings
    assert (late.start, late.end) == (4, 8)
    assert late.first_seen == T, "the clock starts when the range was first missing"
    assert late.last_seen == T + DAY
    assert late.failure is FailureClass.TRANSIENT
    assert len(late.receipts) == 2, "every failed attempt keeps its receipt"


def test_a_range_closes_only_when_the_store_holds_it() -> None:
    tracker = AvailabilityTracker()
    store = EntryStore()
    tracker.observe(report(gap(4, 8, 404)), store, at=T)
    tracker.observe(report(), store, at=T + DAY)
    assert tracker.outstanding(LOG), "a walk that did not ask is not evidence the range is served"
    hold(store, 4, 5, 7)
    tracker.observe(report(), store, at=T + DAY)
    (left,) = tracker.outstanding(LOG)
    assert (left.start, left.end) == (6, 7)
    assert left.first_seen == T


def test_a_wider_gap_keeps_the_old_part_old() -> None:
    tracker = AvailabilityTracker()
    store = EntryStore()
    tracker.observe(report(gap(4, 6, 500)), store, at=T)
    tracker.observe(report(gap(2, 8, 500)), store, at=T + DAY / 2)
    audit = tracker.audit(LOG, now=T + DAY, params=PARAMS)
    assert [(r.start, r.end) for r in audit.findings] == [(4, 6)]
    assert len(tracker.outstanding(LOG)) == 3


@pytest.mark.parametrize(
    ("status", "state", "expected"),
    [
        (500, GapState.UNREACHABLE, FailureClass.TRANSIENT),
        (503, GapState.UNREACHABLE, FailureClass.TRANSIENT),
        (404, GapState.UNREACHABLE, FailureClass.REFUSED),
        (400, GapState.UNREACHABLE, FailureClass.REFUSED),
        (502, GapState.UNREACHABLE, FailureClass.UNKNOWN),
        (None, GapState.UNREACHABLE, FailureClass.UNKNOWN),
        (200, GapState.EMPTY_WITHIN_TREE, FailureClass.EMPTY_WITHIN_TREE),
    ],
)
def test_failures_are_classified_from_the_receipt(
    status: int | None, state: GapState, expected: FailureClass
) -> None:
    """RFC9162§5¶12 names 500 and 503 as transient; §5¶13 any 4xx as a request problem; the rest is unknown."""
    assert classify(gap(0, 1, status, state)) is expected
    assert classify(Gap(0, 1, GapState.UNREACHABLE, "no request", None)) is FailureClass.UNKNOWN


def test_budget_and_conflict_gaps_are_not_unavailability() -> None:
    tracker = AvailabilityTracker()
    tracker.observe(
        report(gap(0, 5, None, GapState.BUDGET), gap(5, 6, 200, GapState.CONFLICT)),
        EntryStore(),
        at=T,
    )
    assert tracker.outstanding(LOG) == ()


def test_without_a_period_or_mmd_the_audit_is_unknown() -> None:
    tracker = AvailabilityTracker()
    tracker.observe(report(gap(0, 1, 503)), EntryStore(), at=T)
    assert tracker.audit(LOG, now=T + 10 * DAY).verdict is Verdict.UNKNOWN
    explicit = tracker.audit(LOG, now=T + 10 * DAY, period=DAY)
    assert explicit.verdict is Verdict.VIOLATED


class ServiceUnavailable:
    """A get-entries endpoint that answers 503 for everything, as a walk's fetcher sees it."""

    def fetch(self, url: str, *, method: str = "GET", body: bytes | None = None) -> Exchange:
        receipt = dataclasses.replace(a_receipt("p-503"), status=503, request_target=url)
        return Exchange(503, "Service Unavailable", (), b"<html>busy</html>", receipt)


def test_a_real_walk_feeds_the_tracker() -> None:
    head = HeadRecord(
        log_id=LOG,
        tree_size=3,
        root_hash=b"\x00" * 32,
        timestamp=0,
        accepted_utc=T.isoformat(),
        receipt=a_receipt(),
        bootstrap=True,
    )
    store = EntryStore()
    walk = LogWalk(origin=ORIGIN, log_id=LOG, fetcher=ServiceUnavailable(), store=store, head=head)
    tracker = AvailabilityTracker()
    tracker.observe(walk.run(), store, at=T)
    tracker.observe(walk.run(), store, at=T + DAY)
    (late,) = tracker.audit(LOG, now=T + DAY, params=PARAMS).findings
    assert (late.start, late.end, late.failure, late.status) == (0, 3, FailureClass.TRANSIENT, 503)
