"""A frozen log: its Final STH is the whole tree, and any other head after it is misbehaviour.

`cl.final-sth`. RFC 9162 section 4.13 paragraph 2: once a log stops accepting submissions and its MMD has
passed, the operator should "issue a final STH and publish it as one of the log's parameters", after which "the
log's private key is no longer needed and can be destroyed". Section 4.1 paragraph 2 says why a client wants it:
to "ensure no new entries can be added without detection". Section 9 paragraph 4 makes freezing a MUST when an
algorithm a live log uses has to be deprecated.

Two consequences, both implemented here as data:

- **The walk's target is the Final STH**, not whatever head the log serves next. `walk_target` returns the
  accepted `HeadRecord` for the Final STH's tree, for `LogWalk(head=...)`; if that head was never accepted
  through `HeadStore.accept` (with its consistency proof), it returns None and says so, because a target that
  bypassed the store's monotonicity checks would be a head nobody verified as part of this log's history.
- **A differing head is misbehaviour.** A head over a larger tree, or a different root at the final size, adds
  or rewrites entries the log promised were final. A head over a smaller tree timestamped at or after the Final
  STH is a new STH over an old tree issued after the freeze. A re-signing of the final tree itself with a later
  timestamp is *not* a finding: section 4.10 paragraph 1 requires a log that accepts nothing to sign the same
  Merkle Tree Hash with a fresh timestamp.

Whether a log is frozen comes from `LogParameters.frozen`, and the Final STH there was verified against the
pinned key when it was recorded (`logparams.LogParameters.with_final_sth`). A log nobody recorded as frozen or
open is UNKNOWN here, never assumed open.

**What `states.assess` should do with this** (states.py is not changed here). A VIOLATED audit is a head the
log signed after promising not to, which is the same evidence class as a divergent head: put it in the
`incident` of the outcome that produced it, and `assess` freezes the log as DIVERGENT.
"""

from __future__ import annotations

from dataclasses import dataclass

from .heads import HeadRecord
from .logparams import LogParameters, Verdict
from .sthaudit import distinct_heads

__all__ = ["FrozenAudit", "FrozenFinding", "WalkTarget", "audit_frozen", "walk_target"]


@dataclass(frozen=True, slots=True)
class WalkTarget:
    """The head a walk should run to, or None with the reason there is none yet."""

    head: HeadRecord | None
    frozen: bool | None
    reason: str


@dataclass(frozen=True, slots=True)
class FrozenFinding:
    head: HeadRecord
    detail: str


@dataclass(frozen=True, slots=True)
class FrozenAudit:
    verdict: Verdict
    findings: tuple[FrozenFinding, ...] = ()
    unknown: tuple[str, ...] = ()


def walk_target(history: tuple[HeadRecord, ...], params: LogParameters) -> WalkTarget:
    """The Final STH's accepted head for a frozen log, else the newest accepted head."""
    heads = [head for head in history if head.log_id == params.log_id]
    final = params.final_sth
    if final is not None:
        for head in heads:
            if final.same_tree(head.tree_size, head.root_hash):
                return WalkTarget(head, True, "the Final STH (RFC9162§4.1¶2) bounds the tree")
        return WalkTarget(
            None,
            True,
            f"the Final STH (size {final.tree_size}) has not been accepted through HeadStore.accept",
        )
    if not heads:
        return WalkTarget(None, params.frozen, "no head accepted for this log")
    newest = max(heads, key=lambda head: (head.tree_size, head.timestamp))
    note = "the log is recorded as open" if params.frozen is False else "frozen state unrecorded"
    return WalkTarget(newest, params.frozen, f"newest accepted head; {note}")


def audit_frozen(history: tuple[HeadRecord, ...], params: LogParameters) -> FrozenAudit:
    """Every head that a frozen log should not have signed, per the module docstring's three cases."""
    if params.frozen is None:
        return FrozenAudit(
            Verdict.UNKNOWN,
            unknown=(f"{params.origin}: nobody recorded whether the log is frozen",),
        )
    final = params.final_sth
    if final is None:
        return FrozenAudit(Verdict.HOLDS)
    findings: list[FrozenFinding] = []
    for head in distinct_heads(history):
        if head.log_id != params.log_id or final.same_tree(head.tree_size, head.root_hash):
            continue
        if head.tree_size > final.tree_size:
            detail = f"size {head.tree_size} is beyond the Final STH's {final.tree_size}"
        elif head.tree_size == final.tree_size:
            detail = f"size {head.tree_size} has a root other than the Final STH's"
        elif head.timestamp >= final.timestamp:
            detail = (
                f"size {head.tree_size} was signed at {head.timestamp}, at or after the Final STH's "
                f"{final.timestamp}, over a tree that is not the final one"
            )
        else:
            continue
        findings.append(FrozenFinding(head, f"{head.summary()}: {detail} (RFC9162§4.13¶2)"))
    if findings:
        return FrozenAudit(Verdict.VIOLATED, findings=tuple(findings))
    return FrozenAudit(Verdict.HOLDS)
