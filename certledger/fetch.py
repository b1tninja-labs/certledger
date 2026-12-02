"""One acquisition pass over one classic (RFC 6962, v1) log, with every network seam injected.

`cl.fetch`. The pieces exist - `keys.verify_sth`, `HeadStore.accept`, `LogWalk` - and this module joins them in
the order the trust model needs, and turns every way the pass can fail into a value in a `FetchReport` rather
than an exception that escapes.

The order is the content:

1. **The pin is looked up before anything is requested.** Authenticity comes only from a log signature over a
   pinned key (I2), so an origin nobody pinned is refused with no request made at all - the same ordering
   `path.FetchPath.fetch` keeps for anchors. The log is chosen by the caller's `origin`, never by the response.
2. **The head is verified before a proof is asked for**, and a proof is asked for only on growth.
   `HeadStore.accept` then decides: a smaller head is `SHRANK` and a same-size different-root head is
   `DIVERGED`, both incidents that stop the pass and are neither clamped nor retried (I4); a growth head whose
   proof does not verify (`ctspy.merkle.verify_consistency`) is `CONSISTENCY_FAILED`. No entry is requested
   after any of these.
3. **The walk is `walk.LogWalk`, unchanged.** It resumes from the end of the contiguous prefix the store
   already holds, so a second pass neither refetches what is held nor treats a held range as new. Completeness
   and absence come from `WalkReport` (the stored leaves' tree hash equals the signed root), never from a count.

Every exchange this pass makes, success or failure, is recorded as a receipt (I6) by wrapping the injected
fetcher, so the report holds the path, vantage and peer identity of each request and not just the ones that
produced a gap.

Wire format: RFC 6962's `get-sth` endpoint, and `get-sth-consistency` (section 4.4, the number the 2026-11-14
citation audit checked for `tools/corpus.py`), whose answer is a JSON `consistency` array of base64 nodes. The
section number of `get-sth` is not cited because it has not been re-read: the primarysource RFC library was empty
when this was written. A first draft said sections 4.2 and 4.3, and 4.2 cannot be right (RFC 6962 erratum 3686 is
on submission to a log and sits in section 4.2). RFC 9162 section 2.1.4.2 is the verification, through ctspy.
Static/tiled logs belong to `ctspy.tilewatch` and are a separate row; v2 STHs are not fetched here.

Known limit: a prior head of size 0 cannot be grown here, because `ctspy.merkle.verify_consistency` requires
`0 < first`; that surfaces as `CONSISTENCY_FAILED` with the format error, never as an acceptance.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from enum import StrEnum

from ctspy.errors import CtspyError, VerificationError
from ctspy.sth import SignedTreeHeadV1

from .entries import EntryStore
from .heads import (
    BadConsistencyProof,
    HeadDivergence,
    HeadRecord,
    HeadStore,
    MissingConsistencyProof,
    TreeShrank,
    UnknownHead,
)
from .keys import KeyRing, UnknownLogKey, verify_sth
from .path import Exchange, FetchFailure, TrustClass
from .receipt import Receipt
from .states import PathOutcome
from .walk import Fetcher, GapState, LogWalk, WalkBudget, WalkReport

__all__ = ["FailureClass", "FetchReport", "Finding", "fetch_log"]


class FailureClass(StrEnum):
    """Each way a pass can fail. Every one is a value in the report; none escapes as an exception."""

    UNPINNED = "UNPINNED"
    BAD_SIGNATURE = "BAD_SIGNATURE"
    SHRANK = "SHRANK"
    DIVERGED = "DIVERGED"
    CONSISTENCY_FAILED = "CONSISTENCY_FAILED"
    CONSISTENCY_UNAVAILABLE = "CONSISTENCY_UNAVAILABLE"
    UNREACHABLE = "UNREACHABLE"
    MALFORMED = "MALFORMED"

    @property
    def incident(self) -> bool:
        """Whether this is the log contradicting the record (it freezes publication), not a fetch problem."""
        return self in (
            FailureClass.SHRANK,
            FailureClass.DIVERGED,
            FailureClass.CONSISTENCY_FAILED,
        )


@dataclass(frozen=True, slots=True)
class Finding:
    """One failure, with the receipt of the fetch it came from (None when no request was made)."""

    kind: FailureClass
    reason: str
    receipt: Receipt | None

    def summary(self) -> str:
        return f"{self.kind.value}: {self.reason}"


@dataclass(frozen=True, slots=True)
class FetchReport:
    """What one pass did: the head, the walk, every receipt, and the finding that stopped it, if any."""

    origin: str
    log_id: bytes | None
    head: HeadRecord | None
    walk: WalkReport | None
    finding: Finding | None
    receipts: tuple[Receipt, ...]

    @property
    def complete(self) -> bool:
        """The walk's own rule: held leaves hash to the signed root. Never recomputed here."""
        return self.finding is None and self.walk is not None and self.walk.complete

    def may_claim_absent(self, index: int) -> bool:
        return self.finding is None and self.walk is not None and self.walk.may_claim_absent(index)

    @property
    def budget_stopped(self) -> bool:
        return self.walk is not None and any(g.state is GapState.BUDGET for g in self.walk.gaps)

    def outcome(self, *, path_id: str, trust_class: TrustClass) -> PathOutcome:
        """This pass as `states.assess` input. The caller names the path; this module does not guess it."""
        finding = self.finding
        if finding is None:
            receipt = self.receipts[0] if self.receipts else None
            return PathOutcome(
                path_id, trust_class, head=self.head, walk=self.walk, receipt=receipt
            )
        if finding.kind in (FailureClass.UNPINNED, FailureClass.BAD_SIGNATURE):
            return PathOutcome(path_id, trust_class, receipt=finding.receipt, authenticated=False)
        if finding.kind.incident:
            return PathOutcome(
                path_id, trust_class, receipt=finding.receipt, incident=finding.summary()
            )
        return PathOutcome(path_id, trust_class, receipt=finding.receipt, failure=finding.summary())

    def summary(self) -> str:
        if self.finding is not None or self.walk is None:
            reason = "no walk" if self.finding is None else self.finding.summary()
            return f"{self.origin}: {reason} ({len(self.receipts)} receipt(s))"
        return f"{self.walk.summary()} ({len(self.receipts)} receipt(s))"


class _Recorder:
    """Wraps the injected fetcher so every exchange, failed ones included, leaves a receipt (I6)."""

    def __init__(self, inner: Fetcher) -> None:
        self.inner = inner
        self.receipts: list[Receipt] = []

    def fetch(self, url: str, *, method: str = "GET", body: bytes | None = None) -> Exchange:
        try:
            exchange = self.inner.fetch(url, method=method, body=body)
        except FetchFailure as failure:
            self.receipts.append(failure.receipt)
            raise
        self.receipts.append(exchange.receipt)
        return exchange


@dataclass(frozen=True, slots=True)
class _Answer:
    """A JSON object answer, or why there is none."""

    document: dict[str, object] | None
    receipt: Receipt | None
    kind: FailureClass
    reason: str


def fetch_log(
    *,
    origin: str,
    ring: KeyRing,
    heads: HeadStore,
    store: EntryStore,
    fetcher: Fetcher,
    budget: WalkBudget | None = None,
) -> FetchReport:
    """One pass over the v1 log at `origin`. Opens no socket: `fetcher` is the whole network."""
    base = origin.rstrip("/")
    try:
        pin = ring.for_origin(base)
    except UnknownLogKey as refusal:
        finding = Finding(FailureClass.UNPINNED, str(refusal), None)
        return FetchReport(base, None, None, None, finding, ())

    recorder = _Recorder(fetcher)

    def stop(kind: FailureClass, reason: str, receipt: Receipt | None) -> FetchReport:
        finding = Finding(kind, reason, receipt)
        return FetchReport(base, pin.log_id, None, None, finding, tuple(recorder.receipts))

    got = _get_json(recorder, f"{base}/ct/v1/get-sth")
    if got.document is None:
        return stop(got.kind, got.reason, got.receipt)
    sth_receipt = got.receipt
    assert sth_receipt is not None
    try:
        sth = SignedTreeHeadV1.from_v1_json(got.document)
    except CtspyError as error:
        return stop(
            FailureClass.MALFORMED, f"the get-sth response is malformed: {error}", sth_receipt
        )
    try:
        verify_sth(sth, ring, origin=base)
    except (VerificationError, CtspyError) as error:
        return stop(FailureClass.BAD_SIGNATURE, str(error), sth_receipt)

    proof: tuple[bytes, ...] | None = None
    try:
        previous: HeadRecord | None = heads.current(pin.log_id)
    except UnknownHead:
        previous = None
    if previous is not None and sth.tree_size > previous.tree_size:
        url = f"{base}/ct/v1/get-sth-consistency?first={previous.tree_size}&second={sth.tree_size}"
        answer = _get_json(recorder, url)
        if answer.document is None:
            return stop(FailureClass.CONSISTENCY_UNAVAILABLE, answer.reason, answer.receipt)
        proof = _nodes(answer.document)
        if proof is None:
            return stop(
                FailureClass.CONSISTENCY_UNAVAILABLE,
                "the get-sth-consistency response has no usable consistency array",
                answer.receipt,
            )

    try:
        head = heads.accept(sth, ring, origin=base, receipt=sth_receipt, consistency=proof)
    except TreeShrank as error:
        return stop(FailureClass.SHRANK, str(error), sth_receipt)
    except HeadDivergence as error:
        return stop(FailureClass.DIVERGED, str(error), sth_receipt)
    except (BadConsistencyProof, MissingConsistencyProof, CtspyError) as error:
        return stop(FailureClass.CONSISTENCY_FAILED, str(error), sth_receipt)

    walk = LogWalk(
        origin=base, log_id=pin.log_id, fetcher=recorder, store=store, head=head, budget=budget
    ).run(start=_held_prefix(store, pin.log_id))
    return FetchReport(base, pin.log_id, head, walk, None, tuple(recorder.receipts))


def _get_json(recorder: _Recorder, url: str) -> _Answer:
    """A 200 JSON object, or the failure class and reason. The receipt is returned either way."""
    try:
        exchange = recorder.fetch(url)
    except FetchFailure as failure:
        return _Answer(None, failure.receipt, FailureClass.UNREACHABLE, str(failure))
    receipt = exchange.receipt
    if exchange.status != 200:
        reason = f"HTTP {exchange.status} {exchange.reason}"
        return _Answer(None, receipt, FailureClass.UNREACHABLE, reason)
    try:
        document = json.loads(exchange.body)
    except (UnicodeDecodeError, ValueError):
        return _Answer(None, receipt, FailureClass.MALFORMED, "the response was not JSON")
    if not isinstance(document, dict):
        return _Answer(None, receipt, FailureClass.MALFORMED, "the response was not a JSON object")
    return _Answer(document, receipt, FailureClass.MALFORMED, "")


def _nodes(answer: dict[str, object]) -> tuple[bytes, ...] | None:
    """RFC 6962 `get-sth-consistency`: `consistency`, an array of base64 nodes. None if it is not that."""
    raw = answer.get("consistency")
    if not isinstance(raw, list):
        return None
    try:
        return tuple(base64.b64decode(str(node), validate=True) for node in raw)
    except (binascii.Error, ValueError):
        return None


def _held_prefix(store: EntryStore, log_id: bytes) -> int:
    """Length of the contiguous run 0..n-1 the store holds: where a resumed walk starts."""
    prefix = 0
    for position in store.positions(log_id):
        if position != prefix:
            break
        prefix += 1
    return prefix
