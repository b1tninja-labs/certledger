"""`cl.dnssec-bind`: a DNSSEC security status is a fact about one RRset, so it is carried with the RRset it covers.

`danegate.dane_gate` used to take a bare status, and a bare status says nothing about *which* data it describes:
a validator's "secure" for `_443._tcp.other.test` handed in for `_443._tcp.host.test` would open the gate for
records nobody validated. This module binds each verdict to the owner name and type it covers
(`RRsetVerdict`), follows the CNAME and DNAME aliases from the name that was asked to the RRset that answered,
and combines the statuses along that chain with the weakest one winning (`bind`). A verdict for another owner
name is never used; it is listed in `BoundStatus.ignored` so the refusal is visible.

The rules, read through the primarysource `rfc_*` tools on 2026-11-14 (errata: RFC 4035 has two verified, none on
section 4.3; RFC 7673 has none):

- **Four statuses, each about "an RRset"**: RFC4035§4.3¶2 (secure), ¶3 (insecure), ¶4 (bogus) and ¶5
  (indeterminate). The values are `namespy.validate.SecurityStatus`'s, so `RRsetVerdict.from_validation` reads a
  `namespy.validate.ValidationVerdict` by its `status.value` and `reason` fields without importing namespy, which
  is not a certledger dependency (pyproject.toml).
- **The whole alias chain must be secure**: RFC7673§3.1¶3, "In the case where the answer is obtained via a chain
  of CNAME and/or DNAME aliases, the whole chain of CNAME and DNAME RRsets MUST also be secure." So the bound
  status is the weakest of every RRset on the chain and the final one.
- **Bogus and indeterminate stop the connection**: RFC7673§3.4¶3, "the client MUST NOT connect to the target
  server". Bogus ranks weakest, then indeterminate, then insecure, then secure, so one bogus link makes the
  whole answer bogus.
- **A name no verdict covers** is not secure and not absent: it is `INDETERMINATE` (RFC4035§4.3¶5, the resolver
  "is not able to determine"), with a reason naming the name. So is an alias loop or a chain longer than
  `MAX_ALIASES`.
"""

from __future__ import annotations

import enum
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

__all__ = [
    "MAX_ALIASES",
    "BoundStatus",
    "DnssecStatus",
    "RRsetVerdict",
    "bind",
    "normalize",
    "weakest",
]


class DnssecStatus(enum.StrEnum):
    """RFC4035§4.3¶2-5, with `namespy.validate.SecurityStatus`'s values. `danegate` re-exports it."""

    SECURE = "secure"
    INSECURE = "insecure"
    BOGUS = "bogus"
    INDETERMINATE = "indeterminate"


#: Aliases followed before the chain is called indeterminate. RFC 7673 names no bound; a loop must end.
MAX_ALIASES = 16

# Weakest first: bogus must abort, indeterminate must not connect, insecure is unusable, secure is usable.
_RANK = {
    DnssecStatus.BOGUS: 0,
    DnssecStatus.INDETERMINATE: 1,
    DnssecStatus.INSECURE: 2,
    DnssecStatus.SECURE: 3,
}


class _StatusLike(Protocol):
    @property
    def value(self) -> str: ...


class _VerdictLike(Protocol):
    """The two fields of `namespy.validate.ValidationVerdict` this module reads."""

    @property
    def status(self) -> _StatusLike: ...

    @property
    def reason(self) -> str: ...


def normalize(name: object) -> str:
    """A domain name as lowercase text with one trailing dot. Accepts a str or anything whose str() is the name
    (a `namespy.names.DomainName`). Case is not significant in DNS names, so `Host.TEST` and `host.test.` bind
    to the same owner."""
    text = str(name).strip()
    if not text:
        raise ValueError("an owner name is empty")
    text = text.lower()
    return text if text.endswith(".") else text + "."


def weakest(statuses: Sequence[DnssecStatus]) -> DnssecStatus:
    """The least secure of `statuses` (RFC7673§3.1¶3). An empty sequence is indeterminate, never secure."""
    if not statuses:
        return DnssecStatus.INDETERMINATE
    return min(statuses, key=_RANK.__getitem__)


@dataclass(frozen=True, slots=True)
class RRsetVerdict:
    """One validator verdict, bound to the RRset it covers: `owner` and `rtype` (a mnemonic such as "TLSA").

    `target` is the alias target for a CNAME or DNAME verdict and must be None for any other type.
    """

    owner: str
    rtype: str
    status: DnssecStatus
    reason: str = ""
    target: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(self, "owner", normalize(self.owner))
        object.__setattr__(self, "rtype", self.rtype.upper())
        object.__setattr__(self, "status", DnssecStatus(self.status))
        alias = self.rtype in ("CNAME", "DNAME")
        if alias and self.target is None:
            raise ValueError(f"a {self.rtype} verdict needs its target")
        if not alias and self.target is not None:
            raise ValueError(f"a {self.rtype} verdict has no alias target")
        if self.target is not None:
            object.__setattr__(self, "target", normalize(self.target))

    @classmethod
    def from_validation(
        cls, owner: object, rtype: str, verdict: _VerdictLike, *, target: object | None = None
    ) -> RRsetVerdict:
        """Bind a `namespy.validate.ValidationVerdict` (read by its fields) to the RRset it was computed for."""
        return cls(
            normalize(owner),
            rtype,
            DnssecStatus(verdict.status.value),
            verdict.reason,
            None if target is None else normalize(target),
        )


@dataclass(frozen=True, slots=True)
class BoundStatus:
    """The security status of the `rtype` RRset at `owner`, with the chain it rests on.

    `final_owner` is the name the answering RRset lives at after alias expansion (the same as `owner` when no
    alias was followed); `chain` lists every verdict used, in order; `ignored` the verdicts for names the
    chain never reached, which therefore contributed nothing.
    """

    owner: str
    rtype: str
    status: DnssecStatus
    final_owner: str | None
    chain: tuple[RRsetVerdict, ...]
    ignored: tuple[RRsetVerdict, ...]
    reason: str

    @property
    def secure(self) -> bool:
        return self.status is DnssecStatus.SECURE

    @property
    def expanded(self) -> bool:
        """Whether at least one alias was followed."""
        return any(v.rtype in ("CNAME", "DNAME") for v in self.chain)

    def covers(self, owner: object, rtype: str = "TLSA") -> bool:
        """Whether this status was bound for `owner` and `rtype` (the name asked, not the alias target)."""
        return self.owner == normalize(owner) and self.rtype == rtype.upper()


def _dname_rewrite(name: str, verdict: RRsetVerdict) -> str | None:
    assert verdict.target is not None
    if name != verdict.owner and name.endswith("." + verdict.owner):
        return name[: -len(verdict.owner)] + verdict.target
    return None


def bind(owner: object, rtype: str, verdicts: Sequence[RRsetVerdict]) -> BoundStatus:
    """The status of the `rtype` RRset at `owner`, from `verdicts` alone.

    From `owner`, the verdict for (name, rtype) ends the chain; a CNAME verdict at the name moves to its target;
    a DNAME verdict at a proper ancestor rewrites the name (the longest such ancestor wins). The bound status is
    the weakest along the chain (RFC7673§3.1¶3). No verdict for a name, a loop, or more than `MAX_ALIASES`
    aliases is `INDETERMINATE` (RFC4035§4.3¶5).
    """
    wanted = rtype.upper()
    start = normalize(owner)
    name = start
    used: list[RRsetVerdict] = []
    seen: set[str] = set()
    final: str | None = None
    reason = ""
    while True:
        exact = [v for v in verdicts if v.owner == name and v.rtype == wanted]
        if exact:
            used.extend(exact)
            final = name
            break
        cname = [v for v in verdicts if v.owner == name and v.rtype == "CNAME"]
        dnames = sorted(
            (v for v in verdicts if v.rtype == "DNAME" and _dname_rewrite(name, v) is not None),
            key=lambda v: len(v.owner),
            reverse=True,
        )
        if cname:
            step = cname[0]
            following = step.target
        elif dnames:
            step = dnames[0]
            following = _dname_rewrite(name, step)
        else:
            reason = f"no verdict covers {wanted} at {name}"
            break
        used.append(step)
        assert following is not None
        if following in seen or len(seen) >= MAX_ALIASES:
            reason = f"the alias chain from {start} loops or exceeds {MAX_ALIASES} aliases"
            final = None
            break
        seen.add(name)
        name = following
    statuses = [v.status for v in used]
    if final is None:
        statuses.append(DnssecStatus.INDETERMINATE)
    status = weakest(statuses)
    aliases = sum(1 for v in used if v.rtype in ("CNAME", "DNAME"))
    if not reason:
        reason = f"{wanted} at {start} is {status.value}" + (
            f" via {aliases} alias(es) to {final}" if aliases else ""
        )
    used_ids = {id(v) for v in used}
    ignored = tuple(v for v in verdicts if id(v) not in used_ids)
    return BoundStatus(start, wanted, status, final, tuple(used), ignored, reason)
