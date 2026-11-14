"""Auditing the timestamps a log signs into its tree heads.

`cl.sth-timestamps`. RFC 9162 section 4.10 paragraph 5 makes two promises about a head's timestamp, both MUST:
it is "at least as recent as the most recent SCT timestamp in the tree", and "each subsequent timestamp MUST
be more recent than the timestamp of the previous update". Section 4.10 paragraph 1 adds a third about the
answer to a request for the latest STH: it "MUST return an STH that is no older than the log's MMD".
`HeadStore.accept` checks sizes, roots and proofs and never compares a timestamp, so a log could break all
three while every head it served was accepted. These checks read what was already accepted; they never stop a
walk and never refuse a head (findings are data).

**Where a leaf's timestamp comes from.** In v1 the leaf's `TimestampedEntry.timestamp` "is the timestamp of the
corresponding SCT issued for this certificate" (RFC 6962 section 3.4 paragraph 8), and in v2 the SCT's
timestamp equals the one in the leaf structure (RFC 9162 section 4.8 paragraph 4). So the newest SCT timestamp
in a tree is the newest leaf timestamp, read with `ctspy.entry.MerkleTreeLeaf.parse` from the stored leaf
octets, never from a re-encoding (I3) and without adding a field to `EntryRecord`.

**A leaf only testifies about a tree it is proven to be in.** A head is audited against its leaves only when
the store holds every index below its size and those leaves hash to its root (RFC 9162 section 2.1.2's tree
hash, computed by `ctspy.merkle.tree_hash`). Otherwise the head is UNKNOWN: a stored leaf with a later
timestamp at an index the head covers is not evidence until the root says that leaf is the one at that index.

**"Subsequent" is ordered by the tree, not by our clock.** Front ends are allowed to lag (RFC 9162 section 5
paragraph 4), so the order in which we *observed* two heads says nothing about the order the log *issued*
them. Two heads of the same tree with different timestamps are a legitimate re-signing (section 4.10 paragraph
1 requires one when no entries arrive), whichever we saw first. What is provable is narrower and is what this
module reports: a head over a larger tree must have been issued after any head over a prefix of it, so its
timestamp must be strictly greater; and two different heads cannot share one timestamp, because one of them
was the later update.

**What `states.assess` should do with these** (states.py is not changed here). A VIOLATED `audit_leaves` or
`audit_progression` is signed evidence of misbehaviour (RFC 9162 section 8.3 paragraph 5) and belongs in the
`incident` of the `PathOutcome` that produced the head, which `assess` already turns into DIVERGENT with a
freeze. A VIOLATED `audit_freshness` is about the log's service rather than its history: it should raise an
alert beside whatever state `assess` derives, and the head's own staleness is already `STALE`'s job.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from enum import StrEnum

from ctspy import entry as ctentry
from ctspy import merkle
from ctspy.errors import CtspyError

from .entries import EntryStore
from .heads import HeadRecord
from .logparams import LogParameters, Verdict

__all__ = [
    "TimestampAudit",
    "TimestampFinding",
    "TimestampRule",
    "audit_freshness",
    "audit_leaves",
    "audit_progression",
    "distinct_heads",
    "leaf_timestamp",
]


class TimestampRule(StrEnum):
    """Which promise a finding breaks, named after the paragraph that makes it."""

    OLDER_THAN_LEAF = "RFC9162§4.10¶5 at least as recent as the newest SCT in the tree"
    DID_NOT_ADVANCE = "RFC9162§4.10¶5 each subsequent timestamp more recent than the previous"
    OLDER_THAN_MMD = "RFC9162§4.10¶1 latest STH no older than the MMD"


@dataclass(frozen=True, slots=True)
class TimestampFinding:
    """One broken timestamp promise, with the heads (and so the receipts) that prove it."""

    rule: TimestampRule
    heads: tuple[HeadRecord, ...]
    detail: str
    leaf_index: int | None = None
    leaf_timestamp: int | None = None


@dataclass(frozen=True, slots=True)
class TimestampAudit:
    """An audit's verdict, its findings, and what it could not check and why."""

    verdict: Verdict
    findings: tuple[TimestampFinding, ...] = ()
    unknown: tuple[str, ...] = ()


def distinct_heads(history: tuple[HeadRecord, ...]) -> tuple[HeadRecord, ...]:
    """One record per signed head: re-observing the same (timestamp, size, root) is not a new update."""
    seen: dict[tuple[int, int, bytes], HeadRecord] = {}
    for record in history:
        seen.setdefault((record.timestamp, record.tree_size, record.root_hash), record)
    return tuple(seen.values())


def leaf_timestamp(leaf: bytes) -> int | None:
    """The SCT timestamp a stored v1 leaf carries, or None when ctspy cannot read the leaf."""
    try:
        return ctentry.MerkleTreeLeaf.parse(leaf).entry.timestamp
    except CtspyError:
        return None


def audit_leaves(history: tuple[HeadRecord, ...], store: EntryStore) -> TimestampAudit:
    """RFC 9162 section 4.10 paragraph 5, first MUST: no head older than the newest leaf in its tree."""
    findings: list[TimestampFinding] = []
    unknown: list[str] = []
    stamps: dict[bytes, list[tuple[int, bytes, int | None]]] = {}
    for head in distinct_heads(history):
        if head.log_id not in stamps:
            stamps[head.log_id] = [
                (index, leaf, leaf_timestamp(leaf)) for index, leaf in store.leaves(head.log_id)
            ]
        prefix = [item for item in stamps[head.log_id] if item[0] < head.tree_size]
        if [item[0] for item in prefix] != list(range(head.tree_size)):
            unknown.append(f"{head.summary()}: {head.tree_size - len(prefix)} leaf(s) not held")
            continue
        if merkle.tree_hash([item[1] for item in prefix]) != head.root_hash:
            unknown.append(f"{head.summary()}: the held leaves do not hash to this head's root")
            continue
        readable = [(index, stamp) for index, _, stamp in prefix if stamp is not None]
        newer = [(index, stamp) for index, stamp in readable if stamp > head.timestamp]
        if newer:
            index, stamp = max(newer, key=lambda item: item[1])
            findings.append(
                TimestampFinding(
                    rule=TimestampRule.OLDER_THAN_LEAF,
                    heads=(head,),
                    detail=(
                        f"{head.summary()} is timestamped {head.timestamp} but leaf {index} of the same "
                        f"tree carries SCT timestamp {stamp}"
                    ),
                    leaf_index=index,
                    leaf_timestamp=stamp,
                )
            )
        elif len(readable) != len(prefix):
            unknown.append(f"{head.summary()}: {len(prefix) - len(readable)} leaf(s) unreadable")
    return _result(findings, unknown)


def audit_progression(history: tuple[HeadRecord, ...]) -> TimestampAudit:
    """RFC 9162 section 4.10 paragraph 5, second MUST, over the heads observed (see the module docstring)."""
    findings: list[TimestampFinding] = []
    heads = sorted(distinct_heads(history), key=lambda head: (head.tree_size, head.timestamp))
    for position, earlier in enumerate(heads):
        for later in heads[position + 1 :]:
            if earlier.tree_size < later.tree_size and earlier.timestamp >= later.timestamp:
                detail = (
                    f"size {later.tree_size} is timestamped {later.timestamp}, not after size "
                    f"{earlier.tree_size}'s {earlier.timestamp}, though it extends that tree"
                )
            elif earlier.timestamp == later.timestamp:
                detail = (
                    f"two different heads share timestamp {later.timestamp} (sizes "
                    f"{earlier.tree_size} and {later.tree_size}); one of them was the later update"
                )
            else:
                continue
            findings.append(
                TimestampFinding(
                    rule=TimestampRule.DID_NOT_ADVANCE, heads=(earlier, later), detail=detail
                )
            )
    return _result(findings, [])


def audit_freshness(
    head: HeadRecord, params: LogParameters, *, now: datetime.datetime | None = None
) -> TimestampAudit:
    """RFC 9162 section 4.10 paragraph 1: the answer to a latest-STH request is no older than the MMD.

    The promise is about the moment the log answered, so `now` defaults to the start of the fetch recorded in
    the head's receipt rather than to the wall clock: a head we fetched last week was not stale when served.
    Pass `now` to audit against another moment. A head that did not come from `get-sth` was not an answer to
    that request, and the paragraph does not apply to it.
    """
    if params.mmd is None:
        return TimestampAudit(Verdict.UNKNOWN, unknown=(f"{params.origin}: no MMD recorded",))
    if "get-sth" not in head.receipt.request_target:
        return TimestampAudit(
            Verdict.UNKNOWN,
            unknown=(f"{head.summary()}: not a get-sth answer ({head.receipt.request_target})",),
        )
    moment = now
    if moment is None:
        try:
            moment = datetime.datetime.fromisoformat(head.receipt.started_utc)
        except ValueError:
            return TimestampAudit(
                Verdict.UNKNOWN,
                unknown=(f"{head.summary()}: the receipt's start time is unreadable",),
            )
    if moment.tzinfo is None:
        return TimestampAudit(
            Verdict.UNKNOWN, unknown=(f"{head.summary()}: a naive time is no time",)
        )
    signed = datetime.datetime.fromtimestamp(head.timestamp / 1000, datetime.UTC)
    age = moment - signed
    if age <= params.mmd:
        return TimestampAudit(Verdict.HOLDS)
    finding = TimestampFinding(
        rule=TimestampRule.OLDER_THAN_MMD,
        heads=(head,),
        detail=f"{head.summary()} was {age} old when served at {moment.isoformat()}, MMD {params.mmd}",
    )
    return TimestampAudit(Verdict.VIOLATED, findings=(finding,))


def _result(findings: list[TimestampFinding], unknown: list[str]) -> TimestampAudit:
    if findings:
        verdict = Verdict.VIOLATED
    elif unknown:
        verdict = Verdict.UNKNOWN
    else:
        verdict = Verdict.HOLDS
    return TimestampAudit(verdict, findings=tuple(findings), unknown=tuple(unknown))
