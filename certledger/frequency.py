"""Counting a log's tree heads against the rate it declared.

`cl.sth-frequency`. RFC 9162 section 4.10 paragraph 1: because "STHs could be used to mark individual clients
(by producing a new STH for each query), a log MUST NOT produce STHs more frequently than its parameters
declare", and section 4.1 paragraph 2 defines the parameter as "the maximum number of STHs the log may produce
in any period equal to the Maximum Merge Delay". Section 8.3 paragraph 3 lists the STH Frequency Count among
the four properties an audit should check, and section 11.3 paragraph 3 says what the evidence is: "a series of
STHs that were issued too closely together".

So the finding keeps the heads. Each `HeadRecord` carries the receipt of the fetch that produced it, and the
receipt's `response_sha256` names the stored response octets that hold the log's signature (PLAN.md step 4:
raw bytes are written before parsing). Those signed heads, not this module's arithmetic, are the proof a third
party can check (section 8.3 paragraph 5).

**What is counted.** Distinct signed heads, identified by (timestamp, tree_size, root_hash): seeing one head
twice is one STH, and a re-signing of the same tree with a fresh timestamp is a new STH - it is exactly what the
paragraph is about, since a per-client head need not change the tree. The window is the log's own timestamps,
because those are what the log signed: wall-clock observation times would count our polling, not its issuing.

**The window is half-open.** "Any period equal to the MMD" is read as [t, t + MMD): two heads exactly one MMD
apart are not counted together. The closed reading would accuse a log for heads that a strict reader says lie
in two periods; an accusation should not rest on the choice of interval, so the narrower reading is the one
that produces findings.

**What `states.assess` should do with this** (states.py is not changed here). A VIOLATED audit is signed proof
of misbehaviour and belongs in a `PathOutcome.incident`, which `assess` turns into DIVERGENT and a freeze; an
UNKNOWN audit (no MMD or no count recorded) changes nothing and should be shown as an unaudited property.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass

from .heads import HeadRecord
from .logparams import LogParameters, Verdict
from .sthaudit import distinct_heads

__all__ = ["FrequencyAudit", "FrequencyFinding", "audit_frequency"]


@dataclass(frozen=True, slots=True)
class FrequencyFinding:
    """More distinct STHs inside one MMD window than the declared count: the heads are the proof."""

    window_start: int
    window_end: int
    allowed: int
    heads: tuple[HeadRecord, ...]

    @property
    def count(self) -> int:
        return len(self.heads)

    def summary(self) -> str:
        return (
            f"{self.count} STHs timestamped in [{self.window_start}, {self.window_end}) ms, more than "
            f"the declared {self.allowed} per MMD (RFC9162§4.10¶1)"
        )


@dataclass(frozen=True, slots=True)
class FrequencyAudit:
    verdict: Verdict
    findings: tuple[FrequencyFinding, ...] = ()
    unknown: tuple[str, ...] = ()


def audit_frequency(history: tuple[HeadRecord, ...], params: LogParameters) -> FrequencyAudit:
    """Slide a window of one MMD across the signed timestamps; report each maximal overfull window once.

    Windows start at each head's timestamp. A window is reported when it holds more than the count and is not
    contained in a window already reported, so a burst of many heads yields one finding holding all of them
    rather than one per head.
    """
    missing = params.missing("mmd", "sth_frequency_count")
    if params.mmd is None or params.sth_frequency_count is None:
        return FrequencyAudit(
            Verdict.UNKNOWN, unknown=(f"{params.origin}: not recorded: {', '.join(missing)}",)
        )
    width = params.mmd // datetime.timedelta(milliseconds=1)
    heads = sorted(
        (head for head in distinct_heads(history) if head.log_id == params.log_id),
        key=lambda head: (head.timestamp, head.tree_size),
    )
    findings: list[FrequencyFinding] = []
    covered_until = -1
    for first, head in enumerate(heads):
        end = head.timestamp + width
        inside = tuple(other for other in heads[first:] if other.timestamp < end)
        last = first + len(inside) - 1
        if len(inside) > params.sth_frequency_count and last > covered_until:
            findings.append(
                FrequencyFinding(
                    window_start=head.timestamp,
                    window_end=end,
                    allowed=params.sth_frequency_count,
                    heads=inside,
                )
            )
            covered_until = last
    if findings:
        return FrequencyAudit(Verdict.VIOLATED, findings=tuple(findings))
    return FrequencyAudit(Verdict.HOLDS)
