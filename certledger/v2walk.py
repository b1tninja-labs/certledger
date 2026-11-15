"""`cl.v2-walk`: walking an RFC 9162 (CT version 2.0) log, with `walk.py`'s discipline and v2's messages.

`walk.py` reads `/ct/v1/get-entries` and stores v1 `MerkleTreeLeaf` records through `entries.py`. A v2 log
answers `GET <Base URL>/ct/v2/get-entries` (RFC9162§5.6¶1) with `log_entry` TransItems (RFC9162§5.6¶2) and
signs `signed_tree_head_v2` TransItems (RFC9162§4.10¶2) naming its log by OID (RFC9162§4.4). No deployed log
speaks v2, so this module is exercised against a synthetic log only.

What carries over from `walk.py` unchanged, and is reused rather than copied: the `Fetcher` seam, the
`WalkBudget`, and the `Gap`/`GapState` record of a range this pass does not have. Every gap is an absence of
*fetch*, never of entry. Position is taken from the request's `start` because RFC9162§5.6¶8 makes returned
entries "sequential beginning with the entry specified by start"; a short page is a cap (¶8) or a partial
response (¶7), and the walk continues from the first index it did not receive. An empty array inside the
signed tree is legal under skew (¶9) and recorded as `EMPTY_WITHIN_TREE`, never as an end.

What is v2-specific, each with its paragraph:

- **The head is a verified v2 STH.** The walk is built from a `SignedTreeHeadV2` and refuses to start unless
  `keys.verify_sth` accepts it for the origin, which matches its `log_id` on the pinned `log_oid`
  (RFC9162§4.4) and its signature over `tree_head` on the pinned key (RFC9162§4.10¶7). Raising there is not a
  finding stopping a walk: no walk has started, and a tree size taken from an unverified head would let a
  short tree read as complete.
- **Every leaf is hashed as served** (RFC9162§4.7¶1, §2.1.1¶5) by `transitem.parse_leaf_v2`. A v1 leaf or
  a non-entry TransItem is a finding (RFC9162§5.6¶3 "All leaves MUST be v2"), stored and hashed like any
  other leaf, because the same paragraph has the client treat what it cannot read as "opaque input to the
  tree". An unknown type is opaque and not a finding at all.
- **Errors are classified, not retried** (RFC9162§5¶12-¶13). 500 and 503 are transient: the same request
  MAY be retried later, and a Retry-After is recorded. Any 4xx is a problem with the request: it SHOULD NOT
  be resubmitted unmodified. Other statuses are recorded as unclassified, since RFC9162§5¶14 gives no more
  guidance. The problem-details `type` of RFC9162§5¶6-¶7 (`urn:ietf:params:trans:error:<token>`, e.g.
  `startUnknown` of RFC9162§5.6¶12) is kept. Each becomes an `UNREACHABLE` gap plus a `ResponseError`
  saying whether an unmodified retry is allowed; a later pass decides.
- **The STH returned with the entries** (RFC9162§5.6¶10, which says the log MUST return the latest STH it
  knows "in any case", so it is read at the top level of the response: an empty `entries` array still
  carries it). It is verified with `verify_sth` and compared with the walk's head; a missing or unverified
  one, a smaller tree, or a different root at the same size, is a finding. None of it moves the walk's
  target, which stays the head it was built with.

Completeness is the tree hash of the stored leaves, contiguous from 0, equalling the verified head's root
(RFC9162§5.6¶11 pointing at §2.1.2). Counting is never enough, and a conflict disqualifies the report.

`WalkReport` is not reused: it has no place for the leaf findings, the classified response errors or the
response STHs, and its `log_id` is the v1 key hash where a v2 log is named by OID. `V2WalkReport` keeps its
`complete`, `covers` and `may_claim_absent` semantics exactly.
"""

from __future__ import annotations

import base64
import binascii
import json
from dataclasses import dataclass
from enum import StrEnum
from typing import Any

from ctspy import merkle
from ctspy.errors import CtspyError
from ctspy.sth import SignedTreeHeadV2, parse_sth_transitem

from .errors import CertLedgerError
from .keys import KeyRing, verify_sth
from .path import Exchange, FetchFailure
from .receipt import Receipt
from .transitem import LeafV2, parse_leaf_v2
from .walk import Fetcher, Gap, GapState, WalkBudget

__all__ = [
    "ErrorClass",
    "LeafConflict",
    "LogWalkV2",
    "ResponseError",
    "V2Finding",
    "V2LeafRecord",
    "V2LeafStore",
    "V2WalkReport",
    "classify_status",
]

PROBLEM_PREFIX = "urn:ietf:params:trans:error:"  # RFC9162§5¶7


class ErrorClass(StrEnum):
    """How RFC9162§5 tells a client to treat a failed request."""

    TRANSIENT = "transient"  # 500, 503: MAY retry unmodified later (RFC9162§5¶12)
    REQUEST = "request"  # any 4xx: not resubmitted without modification (RFC9162§5¶13)
    UNCLASSIFIED = "unclassified"  # any other non-2xx; RFC9162§5¶14 gives no further guidance
    TRANSPORT = "transport"  # no HTTP response at all
    MALFORMED = "malformed"  # a 2xx whose body is not a get-entries response


def classify_status(status: int) -> ErrorClass | None:
    """None for a success; otherwise the class of RFC9162§5¶12-¶14."""
    if 200 <= status < 300:
        return None
    if status in (500, 503):
        return ErrorClass.TRANSIENT
    if 400 <= status < 500:
        return ErrorClass.REQUEST
    return ErrorClass.UNCLASSIFIED


@dataclass(frozen=True, slots=True)
class ResponseError:
    """A request that produced no entries, with what RFC9162§5 says may be done about it."""

    start: int
    end: int
    status: int | None
    error_class: ErrorClass
    problem_type: str | None
    detail: str
    retry_after: str | None
    receipt: Receipt

    @property
    def retry_unmodified(self) -> bool:
        """RFC9162§5¶12 permits retrying a 500/503 unmodified; RFC9162§5¶13 rules it out for a 4xx."""
        return self.error_class in (ErrorClass.TRANSIENT, ErrorClass.TRANSPORT)


@dataclass(frozen=True, slots=True)
class V2Finding:
    """Something the log served that RFC 9162 forbids. Data, never an exception that stops the walk."""

    code: str
    index: int | None
    detail: str
    receipt: Receipt


@dataclass(frozen=True, slots=True)
class V2LeafRecord:
    """A stored leaf at a position, with the receipt of the fetch that produced it (I6)."""

    log_id: bytes
    index: int
    leaf: LeafV2
    receipt: Receipt


class LeafConflict(CertLedgerError):
    """One position served with two different leaves: the log changed its tree."""


class V2LeafStore:
    """v2 leaves keyed by (log OID, index). Append-only; a changed leaf is refused, never overwritten."""

    def __init__(self) -> None:
        self._by_position: dict[tuple[bytes, int], V2LeafRecord] = {}

    def add(self, record: V2LeafRecord) -> V2LeafRecord:
        previous = self._by_position.get((record.log_id, record.index))
        if previous is not None:
            if previous.leaf.raw != record.leaf.raw:
                raise LeafConflict(
                    f"log {record.log_id.hex()} index {record.index} served two different leaves: "
                    f"{previous.leaf.leaf_hash.hex()[:16]} and {record.leaf.leaf_hash.hex()[:16]}"
                )
            return previous
        self._by_position[(record.log_id, record.index)] = record
        return record

    def get(self, log_id: bytes, index: int) -> V2LeafRecord | None:
        return self._by_position.get((log_id, index))

    def positions(self, log_id: bytes) -> tuple[int, ...]:
        return tuple(sorted(index for owner, index in self._by_position if owner == log_id))

    def root_hash(self, log_id: bytes) -> bytes | None:
        """MTH over the stored leaves' original octets, or None unless they run contiguously from 0."""
        held = self.positions(log_id)
        if not held or list(held) != list(range(len(held))):
            return None
        return merkle.tree_hash([self._by_position[(log_id, index)].leaf.raw for index in held])


@dataclass(frozen=True, slots=True)
class V2WalkReport:
    """What one v2 walk achieved, against the verified v2 head it was built with."""

    log_id: bytes
    origin: str
    tree_size: int
    entries: int
    requests: int
    response_bytes: int
    page_cap: int | None
    gaps: tuple[Gap, ...]
    errors: tuple[ResponseError, ...]
    findings: tuple[V2Finding, ...]
    root_hash: bytes | None
    head_root: bytes

    @property
    def conflicted(self) -> bool:
        return any(gap.state is GapState.CONFLICT for gap in self.gaps)

    @property
    def complete(self) -> bool:
        """The stored leaves are the whole tree *and* their tree hash is the signed v2 root (RFC9162§2.1.2)."""
        return (
            not self.conflicted
            and self.entries == self.tree_size
            and self.root_hash is not None
            and self.root_hash == self.head_root
        )

    def missing(self) -> int:
        return sum(gap.count for gap in self.gaps)

    def covers(self, index: int) -> bool:
        """Whether the walk read this index. Unknown is not the same as absent."""
        return 0 <= index < self.tree_size and not any(gap.covers(index) for gap in self.gaps)

    def may_claim_absent(self, index: int) -> bool:
        return self.complete and self.covers(index)

    def findings_of(self, code: str) -> tuple[V2Finding, ...]:
        return tuple(finding for finding in self.findings if finding.code == code)


class LogWalkV2:
    """Reads a v2 log's leaves from 0 to a verified v2 head's tree size, within a budget."""

    def __init__(
        self,
        *,
        origin: str,
        head: SignedTreeHeadV2,
        ring: KeyRing,
        fetcher: Fetcher,
        store: V2LeafStore | None = None,
        budget: WalkBudget | None = None,
    ) -> None:
        self.origin = origin.rstrip("/")
        self.pin = verify_sth(head, ring, origin=origin)  # raises VerificationError: no walk starts
        if self.pin.log_oid is None:  # pragma: no cover - verify_sth refuses a v2 head without one
            raise ValueError("a verified v2 head always has a pinned log_oid")
        self.log_id = self.pin.log_oid
        self.head = head
        self.ring = ring
        self.fetcher = fetcher
        self.store = store if store is not None else V2LeafStore()
        self.budget = budget if budget is not None else WalkBudget()
        self._cap: int | None = None

    @property
    def tree_size(self) -> int:
        return self.head.tree_head.tree_size

    def run(self, *, start: int = 0) -> V2WalkReport:
        """One forward sweep from `start`; gaps are recorded, never retried inside the pass."""
        index = start
        requests = 0
        response_bytes = 0
        gaps: list[Gap] = []
        errors: list[ResponseError] = []
        findings: list[V2Finding] = []
        while index < self.tree_size:
            if requests >= self.budget.requests:
                gaps.append(
                    Gap(
                        index,
                        self.tree_size,
                        GapState.BUDGET,
                        f"request budget of {self.budget.requests} exhausted",
                        None,
                    )
                )
                break
            want = self._want(index)
            end = index + want
            requests += 1
            try:
                exchange = self.fetcher.fetch(self._url(index, want))
            except FetchFailure as failure:
                errors.append(
                    ResponseError(
                        index,
                        end,
                        None,
                        ErrorClass.TRANSPORT,
                        None,
                        str(failure),
                        None,
                        failure.receipt,
                    )
                )
                gaps.append(Gap(index, end, GapState.UNREACHABLE, str(failure), failure.receipt))
                index = end
                continue

            response_bytes += len(exchange.body)
            outcome = _read_response(index, end, exchange)
            if isinstance(outcome, ResponseError):
                failed = outcome
                errors.append(failed)
                gaps.append(
                    Gap(
                        index,
                        end,
                        GapState.UNREACHABLE,
                        f"{failed.error_class.value}: {failed.detail}",
                        exchange.receipt,
                    )
                )
                index = end
                continue

            findings.extend(self._check_response_sth(outcome.get("sth"), exchange.receipt))
            batch = [item for item in outcome["entries"] if isinstance(item, dict)]
            if not batch:
                gaps.append(
                    Gap(
                        index,
                        end,
                        GapState.EMPTY_WITHIN_TREE,
                        f"get-entries returned no entries inside tree size {self.tree_size} "
                        "(legal under skew, RFC9162§5.6¶9; the head and this response disagree)",
                        exchange.receipt,
                    )
                )
                index = end
                continue
            batch = batch[
                :want
            ]  # entries past `end` were not asked for; position comes from the request
            if self._cap is None and len(batch) < want:
                self._cap = len(batch)

            stored, state, reason = self._store_batch(index, batch, exchange.receipt, findings)
            if state is GapState.CONFLICT:
                gaps.append(
                    Gap(index, index + max(stored, len(batch)), state, reason, exchange.receipt)
                )
                break
            if state is not None:
                gaps.append(
                    Gap(index + stored, index + stored + 1, state, reason, exchange.receipt)
                )
                index = index + stored + 1
                continue
            index += len(batch)
            if response_bytes >= self.budget.response_bytes:
                gaps.append(
                    Gap(
                        index,
                        self.tree_size,
                        GapState.BUDGET,
                        f"response budget of {self.budget.response_bytes} bytes exhausted",
                        exchange.receipt,
                    )
                )
                break

        return V2WalkReport(
            log_id=self.log_id,
            origin=self.origin,
            tree_size=self.tree_size,
            entries=len(self.store.positions(self.log_id)),
            requests=requests,
            response_bytes=response_bytes,
            page_cap=self._cap,
            gaps=tuple(gaps),
            errors=tuple(errors),
            findings=tuple(findings),
            root_hash=self.store.root_hash(self.log_id),
            head_root=self.head.tree_head.root_hash,
        )

    def _want(self, index: int) -> int:
        size = self._cap if self._cap is not None else self.budget.page
        return max(1, min(size, self.tree_size - index))

    def _url(self, index: int, want: int) -> str:
        """RFC9162§5.6¶1-¶2: 0-based inclusive `start` and `end`, in decimal; ¶5 start <= end holds."""
        return f"{self.origin}/ct/v2/get-entries?start={index}&end={index + want - 1}"

    def _store_batch(
        self,
        index: int,
        batch: list[dict[str, Any]],
        receipt: Receipt,
        findings: list[V2Finding],
    ) -> tuple[int, GapState | None, str]:
        for offset, item in enumerate(batch):
            position = index + offset
            try:
                raw = base64.b64decode(item["log_entry"], validate=True)
            except (KeyError, TypeError, binascii.Error) as failure:
                return (
                    offset,
                    GapState.UNREACHABLE,
                    f"log_entry at {position} was undecodable: {type(failure).__name__}: {failure}",
                )
            leaf = parse_leaf_v2(raw)
            if leaf.finding is not None:
                findings.append(V2Finding(f"leaf-{leaf.kind}", position, leaf.finding, receipt))
            try:
                self.store.add(V2LeafRecord(self.log_id, position, leaf, receipt))
            except LeafConflict as conflict:
                return offset, GapState.CONFLICT, str(conflict)
        return len(batch), None, ""

    def _check_response_sth(self, value: object, receipt: Receipt) -> list[V2Finding]:
        """RFC9162§5.6¶10: the latest STH the log knows comes back with every get-entries response."""
        if value is None:
            return [
                V2Finding(
                    "sth-missing", None, "no sth in the response (RFC9162§5.6¶10 MUST)", receipt
                )
            ]
        try:
            if not isinstance(value, str):
                raise TypeError(f"sth is {type(value).__name__}, not a base64 string")
            sth = parse_sth_transitem(base64.b64decode(value, validate=True))
            verify_sth(sth, self.ring, origin=self.origin)
        except (TypeError, binascii.Error, CtspyError, CertLedgerError) as problem:
            return [
                V2Finding(
                    "sth-unverified",
                    None,
                    f"the response's sth is not a v2 STH this pin verifies: {problem}",
                    receipt,
                )
            ]
        size, root = sth.tree_head.tree_size, sth.tree_head.root_hash
        if size == self.tree_size and root != self.head.tree_head.root_hash:
            return [
                V2Finding(
                    "sth-divergent",
                    None,
                    f"two verified roots for tree size {size}: {root.hex()} and "
                    f"{self.head.tree_head.root_hash.hex()}",
                    receipt,
                )
            ]
        if size < self.tree_size:
            return [
                V2Finding(
                    "sth-behind",
                    None,
                    f"the response's verified STH has tree size {size}, behind the walk's "
                    f"{self.tree_size} (skew, RFC9162§5¶4, or a shrinking tree)",
                    receipt,
                )
            ]
        return []


def _read_response(start: int, end: int, exchange: Exchange) -> dict[str, Any] | ResponseError:
    """The get-entries response object, or the classified reason this exchange yielded none."""
    error = _response_error(start, end, exchange)
    if error is not None:
        return error
    document, problem = _document(exchange.body)
    if document is None:
        return ResponseError(
            start, end, exchange.status, ErrorClass.MALFORMED, None, problem, None, exchange.receipt
        )
    return document


def _response_error(start: int, end: int, exchange: Exchange) -> ResponseError | None:
    """Classify a non-2xx response per RFC9162§5¶12-¶14, keeping the problem-details type (¶6-¶7)."""
    error_class = classify_status(exchange.status)
    if error_class is None:
        return None
    problem_type: str | None = None
    detail = f"HTTP {exchange.status} {exchange.reason}"
    try:
        problem = json.loads(exchange.body)
    except (UnicodeDecodeError, ValueError):
        problem = None
    if isinstance(problem, dict):
        kind = problem.get("type")
        if isinstance(kind, str):
            problem_type = (
                kind.removeprefix(PROBLEM_PREFIX) if kind.startswith(PROBLEM_PREFIX) else kind
            )
        text = problem.get("detail")
        if isinstance(text, str):
            detail = f"{detail}: {text}"
    retry_after = next(
        (value for name, value in exchange.headers if name.lower() == "retry-after"), None
    )
    return ResponseError(
        start,
        end,
        exchange.status,
        error_class,
        problem_type,
        detail,
        retry_after,
        exchange.receipt,
    )


def _document(body: bytes) -> tuple[dict[str, Any] | None, str]:
    """The response object, or why it is not one. No `entries` array is a failed fetch, never an empty tree."""
    try:
        document = json.loads(body)
    except (UnicodeDecodeError, ValueError) as failure:
        return None, f"response was not JSON: {type(failure).__name__}"
    if not isinstance(document, dict):
        return None, f"response JSON was {type(document).__name__}, not an object"
    if not isinstance(document.get("entries"), list):
        return None, "response JSON had no entries array"
    return document, ""
