"""Run one request across every configured path, and say what the set of answers amounts to.

`cl.multi-path`, trust model I7 and section 8, PLAN.md "Paths as a first-class interface": a publishable
observation needs two paths from different classes. `states.assess` already turns several `PathOutcome`
values into a state and derives `supports_absence`; this module is the acquisition half that produces those
outcomes and separates four situations that a bare "the fetch failed" collapses:

- `AGREE`: every path answered, and every answer is the same bytes.
- `REFUSED_ON_ALL`: no path produced a usable answer. That is unreachability, never absence of an entry.
- `ANSWERED_DIFFERENTLY`: two usable answers differ. A finding, so `FanoutResult.evidence` keeps both
  bodies with their receipts and hashes; it outranks a refusal on a third path, as `DIVERGENT` outranks
  `UNREACHABLE` in states.py.
- `PARTIAL`: some answered and agreed, others were refused or could not be counted, so the answer is
  corroborated by fewer paths than were configured.

**Independence is counted, never assumed.** Among paths that answered with the same bytes, paths sharing a
trust class, a vantage label or a (known) autonomous system are one witness, and the number reported is the
distinct trust classes among the witnesses. A response counts only if its receipt names this path and class,
succeeded, carries a peer address and a peer SPKI hash (I6), and its recorded hash equals the hash of the
body we hold. Anything else is kept in the result, marked uncounted with the reason, and reaches states.py
as an unauthenticated path rather than as agreement.

`supports_absence` is not re-derived here. `FanoutResult.observe` hands one `PathOutcome` per witness to
`states.assess`, and `supports_absence` is that observation's own property. With no head parser the "head"
is a digest of the response, so equal bytes are equal heads and different bytes are an equivocation; a
caller fetching `get-sth` passes `head_of` to use the real tree head. Only the corroboration route of that
rule can be reached from here: the other route, a walk proving the whole tree, belongs to `walk.py`.

**What this does not prove.** Whether two configured paths are really independent networks is
configuration and money, not code. A `TrustClass` is a label the operator wrote down; nothing here can
check that a "hosted" vantage is not behind the same filtering middlebox or the same resolver as the "local"
one, and a test cannot either. The tests use injected fake paths with distinct classes, which proves the
counting and classification logic and nothing about independence. The gate in ROADMAP.md stands: a
configured second vantage that is another network and another resolver, run live. Likewise PLAN.md's rule
that one completeness path must not traverse the local network is a property of configuration.
"""

from __future__ import annotations

import datetime
import hashlib
from collections.abc import Callable, Hashable, Sequence
from dataclasses import dataclass
from enum import StrEnum
from typing import Protocol

from .heads import HeadRecord
from .path import Exchange, FetchFailure, TrustClass, Vantage
from .receipt import Receipt
from .states import LogObservation, PathOutcome, assess

__all__ = [
    "Evidence",
    "Fanout",
    "FanoutResult",
    "Fetcher",
    "PathResponse",
    "Witness",
    "classify",
    "fan_out",
]


class Fetcher(Protocol):
    """What a configured path offers; `FetchPath` satisfies it, and so does a test double."""

    path_id: str
    vantage: Vantage

    def fetch(self, url: str, *, method: str = "GET", body: bytes | None = None) -> Exchange: ...


class Fanout(StrEnum):
    AGREE = "agree"
    REFUSED_ON_ALL = "refused-on-all"
    ANSWERED_DIFFERENTLY = "answered-differently"
    PARTIAL = "partial"


@dataclass(frozen=True, slots=True)
class PathResponse:
    """What one path did with the request: an exchange, or a failure, and whether it may be counted."""

    path_id: str
    vantage: Vantage
    exchange: Exchange | None
    receipt: Receipt | None
    failure: str | None
    uncounted: str | None

    @property
    def counts(self) -> bool:
        return self.failure is None and self.uncounted is None

    @property
    def reason(self) -> str | None:
        return self.failure if self.failure is not None else self.uncounted


@dataclass(frozen=True, slots=True)
class Witness:
    """One independent witness: the paths merged into it, and the one that represents it."""

    representative: str
    path_ids: tuple[str, ...]
    trust_class: TrustClass


@dataclass(frozen=True, slots=True)
class Evidence:
    """One side of a disagreement, kept whole so the finding can be re-examined."""

    path_id: str
    receipt: Receipt
    sha256: str
    body: bytes


@dataclass(frozen=True, slots=True)
class _Group:
    key: Hashable
    members: tuple[PathResponse, ...]
    witnesses: tuple[Witness, ...]

    @property
    def classes(self) -> tuple[str, ...]:
        return tuple(sorted({witness.trust_class.value for witness in self.witnesses}))


@dataclass(frozen=True, slots=True)
class FanoutResult:
    url: str
    method: str
    classification: Fanout
    responses: tuple[PathResponse, ...]
    groups: tuple[_Group, ...]

    @property
    def counted(self) -> tuple[PathResponse, ...]:
        return tuple(response for response in self.responses if response.counts)

    @property
    def refused(self) -> tuple[PathResponse, ...]:
        return tuple(response for response in self.responses if not response.counts)

    def _best(self) -> _Group | None:
        """The answer with the most distinct classes; the first in configuration order on a tie."""
        best: _Group | None = None
        for group in self.groups:
            if best is None or len(group.classes) > len(best.classes):
                best = group
        return best

    @property
    def witnesses(self) -> tuple[Witness, ...]:
        best = self._best()
        return () if best is None else best.witnesses

    @property
    def independent_classes(self) -> int:
        """Distinct trust classes among the witnesses of the best-corroborated answer."""
        best = self._best()
        return 0 if best is None else len(best.classes)

    @property
    def evidence(self) -> tuple[Evidence, ...]:
        """Every counted response, with receipt and hash, but only when answers differed."""
        if self.classification is not Fanout.ANSWERED_DIFFERENTLY:
            return ()
        found: list[Evidence] = []
        for response in self.counted:
            assert response.exchange is not None
            assert response.receipt is not None
            found.append(
                Evidence(
                    response.path_id,
                    response.receipt,
                    hashlib.sha256(response.exchange.body).hexdigest(),
                    response.exchange.body,
                )
            )
        return tuple(found)

    @property
    def supports_absence(self) -> bool:
        """The states.py rule, applied to this pass; see `observe`."""
        return self.observe(b"", self.url).supports_absence

    def observe(
        self,
        log_id: bytes,
        origin: str,
        *,
        head_of: Callable[[Exchange], HeadRecord] | None = None,
        now: datetime.datetime | None = None,
    ) -> LogObservation:
        """Hand the outcomes to `states.assess`, which alone produces a state.

        One outcome per witness of each answer, so two paths in one class or one AS cannot inflate
        corroboration; a refused path is a `failure`; an answer that could not be counted is an
        unauthenticated path, which states.py keeps out of agreement and alerts on.
        """
        moment = now if now is not None else datetime.datetime.now(datetime.UTC)
        by_id = {response.path_id: response for response in self.responses}

        def digest_head(response: PathResponse, token: bytes) -> HeadRecord:
            assert response.receipt is not None
            return HeadRecord(
                log_id=log_id,
                tree_size=0,
                root_hash=token,
                timestamp=0,
                accepted_utc=moment.isoformat(),
                receipt=response.receipt,
                bootstrap=False,
            )

        outcomes: list[PathOutcome] = []
        for group in self.groups:
            token = hashlib.sha256(repr(group.key).encode()).digest()
            for witness in group.witnesses:
                response = by_id[witness.representative]
                assert response.exchange is not None
                try:
                    head = (
                        head_of(response.exchange)
                        if head_of is not None
                        else digest_head(response, token)
                    )
                except Exception as exc:  # a head that will not parse is a failed answer
                    outcomes.append(_failed(response, f"head unreadable: {exc}"))
                    continue
                outcomes.append(
                    PathOutcome(
                        path_id=response.path_id,
                        trust_class=response.vantage.trust_class,
                        head=head,
                        receipt=response.receipt,
                    )
                )
        for response in self.refused:
            if response.failure is None and response.exchange is not None:
                token = hashlib.sha256(response.exchange.body).digest()
                outcomes.append(
                    PathOutcome(
                        path_id=response.path_id,
                        trust_class=response.vantage.trust_class,
                        head=digest_head(response, token),
                        receipt=response.receipt,
                        authenticated=False,
                    )
                )
            else:
                outcomes.append(_failed(response, response.reason or "refused"))
        return assess(log_id, origin, tuple(outcomes), now=moment)


def _failed(response: PathResponse, why: str) -> PathOutcome:
    return PathOutcome(
        path_id=response.path_id,
        trust_class=response.vantage.trust_class,
        receipt=response.receipt,
        failure=why,
    )


def fan_out(
    paths: Sequence[Fetcher],
    url: str,
    *,
    method: str = "GET",
    body: bytes | None = None,
    identity: Callable[[bytes], Hashable] | None = None,
) -> FanoutResult:
    """Send one request over every path, in configuration order, and classify the answers.

    A path that raises is a refusal with the reason recorded, never an exception that stops the others.
    """
    if not paths:
        raise ValueError("fan_out needs at least one configured path")
    ids = [path.path_id for path in paths]
    if len(set(ids)) != len(ids):
        raise ValueError(f"path ids must be distinct, or two paths are one in the record: {ids}")
    responses: list[PathResponse] = []
    for path in paths:
        try:
            exchange = path.fetch(url, method=method, body=body)
        except FetchFailure as exc:
            responses.append(
                PathResponse(path.path_id, path.vantage, None, exc.receipt, str(exc), None)
            )
            continue
        except Exception as exc:
            what = f"{type(exc).__name__}: {exc}"
            responses.append(PathResponse(path.path_id, path.vantage, None, None, what, None))
            continue
        responses.append(
            PathResponse(
                path.path_id,
                path.vantage,
                exchange,
                exchange.receipt,
                None,
                _why_uncounted(path, exchange),
            )
        )
    return classify(url, method, tuple(responses), identity=identity)


def _why_uncounted(path: Fetcher, exchange: Exchange) -> str | None:
    """Why an answer may not count as a witness, or None if it may (I6)."""
    receipt = exchange.receipt
    if receipt.path_id != path.path_id:
        return f"receipt names path {receipt.path_id!r}, not {path.path_id!r}"
    if receipt.trust_class != path.vantage.trust_class.value:
        return (
            f"receipt names class {receipt.trust_class!r}, not {path.vantage.trust_class.value!r}"
        )
    if not receipt.succeeded:
        return f"refused: {receipt.error or f'HTTP {receipt.status}'}"
    if not receipt.peer_address or not receipt.peer_spki_sha256:
        return "no peer identity in the receipt"
    if receipt.response_sha256 != Receipt.hash_response(exchange.body):
        return "receipt hash does not match the body held"
    return None


def _key(response: PathResponse, identity: Callable[[bytes], Hashable] | None) -> Hashable:
    assert response.exchange is not None
    raw = ("raw", hashlib.sha256(response.exchange.body).hexdigest())
    if identity is None:
        return raw
    try:
        return ("id", identity(response.exchange.body))
    except Exception:
        return raw


def _witnesses(members: tuple[PathResponse, ...]) -> tuple[Witness, ...]:
    """Merge members sharing a class, a vantage label or a known autonomous system into one witness."""
    parent = list(range(len(members)))

    def find(index: int) -> int:
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    seen: dict[tuple[str, object], int] = {}
    for index, member in enumerate(members):
        vantage = member.vantage
        keys: list[tuple[str, object]] = [
            ("class", vantage.trust_class),
            ("label", vantage.label()),
        ]
        if vantage.autonomous_system is not None:
            keys.append(("as", vantage.autonomous_system))
        for key in keys:
            if key in seen:
                parent[find(index)] = find(seen[key])
            else:
                seen[key] = index
    merged: dict[int, list[PathResponse]] = {}
    for index, member in enumerate(members):
        merged.setdefault(find(index), []).append(member)
    return tuple(
        Witness(
            representative=items[0].path_id,
            path_ids=tuple(item.path_id for item in items),
            trust_class=items[0].vantage.trust_class,
        )
        for items in merged.values()
    )


def classify(
    url: str,
    method: str,
    responses: tuple[PathResponse, ...],
    *,
    identity: Callable[[bytes], Hashable] | None = None,
) -> FanoutResult:
    """The four-way split. A refusal on every path is not an absence, and a disagreement outranks it."""
    counted = [response for response in responses if response.counts]
    grouped: dict[Hashable, list[PathResponse]] = {}
    for response in counted:
        grouped.setdefault(_key(response, identity), []).append(response)
    groups = tuple(
        _Group(key, tuple(members), _witnesses(tuple(members))) for key, members in grouped.items()
    )
    if not counted:
        kind = Fanout.REFUSED_ON_ALL
    elif len(groups) > 1:
        kind = Fanout.ANSWERED_DIFFERENTLY
    elif len(counted) < len(responses):
        kind = Fanout.PARTIAL
    else:
        kind = Fanout.AGREE
    return FanoutResult(url, method, kind, responses, groups)
