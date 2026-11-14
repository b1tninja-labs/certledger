"""Entries a log keeps failing to serve, tracked across walks until the wait itself is the finding.

`cl.entry-availability`. RFC 9162 section 8.2 paragraph 6, step 3 of a monitor's loop: fetch the new entries,
and "if they remain unavailable for an extended period, then this should be viewed as misbehavior on the part
of the log". One walk cannot see that: `walk.py` records each unread range as a `Gap` for that pass and starts
again next time. This module keeps the ranges between passes with the time each position was first seen
missing, so a range that is still unread after a configured period becomes a finding.

**The period defaults to the MMD.** The RFC sets no length for "extended". The MMD is the log's own statement
of how long an accepted entry may take to appear in the tree; an entry the tree already commits to and the log
still will not serve after that long has been withheld for longer than the log said anything could take. With
no period given and no MMD recorded the audit is UNKNOWN, never a guessed default.

**Why a range failed is kept, and kept apart.** Section 5 paragraph 12: clients "SHOULD treat 500 Internal
Server Error and 503 Service Unavailable responses as transient failures"; paragraph 13: "any 4xx error" is "a
problem with the request". `walk.py` files both as `UNREACHABLE`, so the class is read here from the receipt the
gap carries (`Receipt.status`) without changing the walk: 500 and 503 are `TRANSIENT`, 4xx is `REFUSED`, an
empty answer inside the signed tree is `EMPTY_WITHIN_TREE` (legal under skew, section 5.6 paragraph 9), and
anything else - another status, no status, no receipt - is `UNKNOWN`. A transient class does not exempt a
range: a log that answers 503 for the same entries for a whole MMD has withheld them.

**What is not counted.** `BUDGET` gaps are this monitor stopping, not the log failing, and `CONFLICT` gaps are
a divergence, which `states.assess` already handles; neither is tracked. A position leaves the tracker only
when the `EntryStore` holds it: a later walk that did not ask for a range is not evidence the range is
available, which is the walk's own "unfetched is never absent" rule applied over time.

**What `states.assess` should do with this** (states.py is not changed here). A finding is not signed
evidence - it is our record of the log's failures to answer - so it should not freeze the log as DIVERGENT. It
should raise an alert and be shown beside the state; `WalkReport.complete` is already False while the range is
missing, so no absence claim can rest on it in the meantime.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass, field, replace
from enum import StrEnum

from .entries import EntryStore
from .logparams import LogParameters, Verdict
from .receipt import Receipt
from .walk import Gap, GapState, WalkReport

__all__ = [
    "AvailabilityAudit",
    "AvailabilityTracker",
    "FailureClass",
    "Outstanding",
    "classify",
]

TRANSIENT_STATUSES = frozenset({500, 503})


class FailureClass(StrEnum):
    """Why a range was not served, as far as the recorded receipt can say."""

    TRANSIENT = "TRANSIENT"  # RFC9162§5¶12: 500 or 503
    REFUSED = "REFUSED"  # RFC9162§5¶13: 4xx, a problem with the request
    EMPTY_WITHIN_TREE = "EMPTY_WITHIN_TREE"  # RFC9162§5.6¶9: an empty array inside the signed tree
    UNKNOWN = "UNKNOWN"


def classify(gap: Gap) -> FailureClass:
    """The failure class of one gap, from its state and the HTTP status in its receipt."""
    if gap.state is GapState.EMPTY_WITHIN_TREE:
        return FailureClass.EMPTY_WITHIN_TREE
    status = None if gap.receipt is None else gap.receipt.status
    if status in TRANSIENT_STATUSES:
        return FailureClass.TRANSIENT
    if status is not None and 400 <= status < 500:
        return FailureClass.REFUSED
    return FailureClass.UNKNOWN


@dataclass(frozen=True, slots=True)
class Outstanding:
    """A range of one log still unread, since when, and what the most recent attempt at it said."""

    log_id: bytes
    start: int
    end: int
    first_seen: datetime.datetime
    last_seen: datetime.datetime
    failure: FailureClass
    status: int | None
    receipts: tuple[Receipt, ...] = ()

    @property
    def count(self) -> int:
        return self.end - self.start

    def summary(self) -> str:
        return (
            f"{self.log_id.hex()[:16]} [{self.start},{self.end}) unread since "
            f"{self.first_seen.isoformat()}, last {self.failure.value}"
            f"{'' if self.status is None else f' HTTP {self.status}'}"
        )


@dataclass(frozen=True, slots=True)
class AvailabilityAudit:
    verdict: Verdict
    findings: tuple[Outstanding, ...] = ()
    period: datetime.timedelta | None = None
    unknown: tuple[str, ...] = ()


@dataclass(slots=True)
class AvailabilityTracker:
    """Unread ranges per log across walks. Append-only in spirit: a range closes only when its leaves arrive."""

    _ranges: list[Outstanding] = field(default_factory=list)

    def outstanding(self, log_id: bytes) -> tuple[Outstanding, ...]:
        return tuple(sorted((r for r in self._ranges if r.log_id == log_id), key=lambda r: r.start))

    def observe(self, report: WalkReport, store: EntryStore, *, at: datetime.datetime) -> None:
        """Fold one walk in: close what the store now holds, then record this walk's unread ranges."""
        if at.tzinfo is None:
            raise ValueError("an observation time must be timezone-aware")
        held = _runs(store.positions(report.log_id))
        kept = [r for r in self._ranges if r.log_id != report.log_id]
        mine = [r for r in self._ranges if r.log_id == report.log_id]
        for start, end in held:
            mine = [piece for r in mine for piece in _without(r, start, end)]
        for gap in report.gaps:
            if gap.state in (GapState.BUDGET, GapState.CONFLICT) or gap.count <= 0:
                continue
            mine = _merge(mine, report.log_id, gap, at)
        self._ranges = kept + mine

    def audit(
        self,
        log_id: bytes,
        *,
        now: datetime.datetime,
        params: LogParameters | None = None,
        period: datetime.timedelta | None = None,
    ) -> AvailabilityAudit:
        """Ranges unread for at least `period` (default: the log's MMD) as of `now`."""
        wait = period if period is not None else (None if params is None else params.mmd)
        if wait is None:
            return AvailabilityAudit(
                Verdict.UNKNOWN, unknown=("no period given and no MMD recorded for this log",)
            )
        late = tuple(r for r in self.outstanding(log_id) if now - r.first_seen >= wait)
        if late:
            return AvailabilityAudit(Verdict.VIOLATED, findings=late, period=wait)
        return AvailabilityAudit(Verdict.HOLDS, period=wait)


def _runs(positions: tuple[int, ...]) -> list[tuple[int, int]]:
    """Sorted positions as half-open [start, end) runs."""
    runs: list[tuple[int, int]] = []
    for index in positions:
        if runs and runs[-1][1] == index:
            runs[-1] = (runs[-1][0], index + 1)
        else:
            runs.append((index, index + 1))
    return runs


def _without(span: Outstanding, start: int, end: int) -> list[Outstanding]:
    """`span` minus [start, end): zero, one or two pieces, each keeping its first-seen time."""
    if end <= span.start or start >= span.end:
        return [span]
    pieces = []
    if span.start < start:
        pieces.append(replace(span, end=start))
    if end < span.end:
        pieces.append(replace(span, start=end))
    return pieces


def _merge(
    spans: list[Outstanding], log_id: bytes, gap: Gap, at: datetime.datetime
) -> list[Outstanding]:
    """Record `gap`: overlapped parts keep their first-seen time, new parts start at `at`."""
    failure = classify(gap)
    status = None if gap.receipt is None else gap.receipt.status
    receipts = () if gap.receipt is None else (gap.receipt,)
    result: list[Outstanding] = []
    uncovered = [(gap.start, gap.end)]
    for span in spans:
        lo, hi = max(span.start, gap.start), min(span.end, gap.end)
        if lo >= hi:
            result.append(span)
            continue
        result.extend(_without(span, lo, hi))
        result.append(
            replace(
                span,
                start=lo,
                end=hi,
                last_seen=at,
                failure=failure,
                status=status,
                receipts=span.receipts + receipts,
            )
        )
        uncovered = [(a, b) for piece in uncovered for (a, b) in _cut(piece, lo, hi) if a < b]
    for a, b in uncovered:
        result.append(
            Outstanding(
                log_id=log_id,
                start=a,
                end=b,
                first_seen=at,
                last_seen=at,
                failure=failure,
                status=status,
                receipts=receipts,
            )
        )
    return result


def _cut(piece: tuple[int, int], lo: int, hi: int) -> list[tuple[int, int]]:
    a, b = piece
    if hi <= a or lo >= b:
        return [piece]
    return [(a, min(b, lo)), (max(a, hi), b)]
