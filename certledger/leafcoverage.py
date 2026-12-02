"""`cl.leaf-coverage-grade`: whether a weak-key screen can speak for one population.

A grade is one issuer, one log, one window, and each curve counted inside that window. It is built on
`certledger.coverage-index/1`: a gap, a partial window, or a coverage-index log row that is not itself
complete stays `unwalked`. Unwalked means unread. It is never "no weak keys".

The screener reads P-384 only. `curve_counts` therefore travel with every grade. P-256 is counted and is
not covered. An issuer whose counted keys are all P-256 is not covered for P-384 either: a zero on the
curve the screener reads is not a screen of that curve.

Nothing here stores a verdict about any key. There is no weak field and no strong field. A finding
belongs to keyproof, after disclosure. `grade` does not read the clock, the disk, or the network.
"""

from __future__ import annotations

import datetime
import itertools
import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from types import MappingProxyType
from typing import Any

from .coverage import REASONS as COVERAGE_RANGE_REASONS
from .leafmeta import CURVES as COUNTED_CURVES
from .leafmeta import UNSCREENABLE

__all__ = [
    "COUNTED_CURVES",
    "CURVE_REASONS",
    "LIMITS",
    "RANGE_REASONS",
    "SCHEMA",
    "SCREENER_CURVES",
    "UNSCREENABLE",
    "WALK",
    "CurveGrade",
    "Verdict",
    "grade",
    "render",
    "validate",
]

SCHEMA = "certledger.leaf-coverage/1"

#: Curves a census may count in `curve_counts`. The screener does not read all of them.
#: The only curve a grade may mark covered. emitm's screener reads P-384 and nothing else.
SCREENER_CURVES = frozenset({"P-384"})

WALK = ("no-head", "unwalked", "complete")
CURVE_REASONS = ("no-head", "unwalked", "unscreened", "not-on-curve", "screener-reads")
#: Why an index is outside this grade. The coverage-index reasons, plus the complement of a short window.
RANGE_REASONS = (*COVERAGE_RANGE_REASONS, "partial-window")

LIMITS = (
    "a grade is one issuer, one log, one window and each curve counted in it, and it says nothing about any other",
    "an unwalked range or a partial window stays unwalked, as in certledger.coverage-index/1, and is never 'no weak keys'",
    "the screener reads P-384 only, so curve_counts travel with every grade: P-256 is not covered, and a P-256-only issuer is not covered for P-384",
    "covered is true only for P-384 when the walk is complete and that count is greater than zero; it means those keys are in the population the screener can read, and it is not a statement that any key is strong or weak",
    "no verdict about any key is stored; findings belong to keyproof, after disclosure",
    "unlogged issuance is invisible to CT; this grade does not describe certificates that were never logged",
    "authenticated false means the issuer SPKI is the one the unsigned chain asserted, not one attribution proved",
    "this grade does not recompute a Merkle Tree Hash; walk is complete only when the window is the whole signed tree, no unwalked range was given, and a coverage-index log row, if given, is itself complete",
)

_HEX64 = re.compile(r"[0-9a-f]{64}")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_FORBIDDEN_KEYS = frozenset(
    {
        "finding",
        "findings",
        "no_weak_keys",
        "private",
        "recovered",
        "strong",
        "verdict",
        "weak",
        "weak_key",
        "weak_keys",
    }
)
_DOC_KEYS = frozenset(
    {
        "curve_counts",
        "curves",
        "issuer",
        "limits",
        "log",
        "schema",
        "unscreenable",
        "unwalked",
        "walk",
        "window",
    }
)
_ISSUER_KEYS = frozenset({"authenticated", "spki_sha256"})
_LOG_KEYS = frozenset({"head", "log_id", "origin"})
_HEAD_KEYS = frozenset({"root_hash", "timestamp", "tree_size"})
_WINDOW_KEYS = frozenset({"end", "not_before_from", "not_before_to", "partial", "start"})
_RANGE_KEYS = frozenset({"end", "reason", "start"})
_CURVE_KEYS = frozenset({"count", "covered", "curve", "reason"})
_COVERAGE_KEYS = frozenset(
    {"complete", "conflicted", "head", "held", "log_id", "origin", "state", "unwalked"}
)


@dataclass(frozen=True, slots=True)
class CurveGrade:
    """One curve inside a grade. `covered` is a population fact, never a key verdict."""

    curve: str
    count: int
    covered: bool
    reason: str


@dataclass(frozen=True, slots=True)
class LogHead:
    tree_size: int
    root_hash: str
    timestamp: int


@dataclass(frozen=True, slots=True)
class IssuerRef:
    spki_sha256: str
    authenticated: bool


@dataclass(frozen=True, slots=True)
class LogRef:
    log_id: str
    origin: str
    head: LogHead | None


@dataclass(frozen=True, slots=True)
class GradeWindow:
    start: int
    end: int
    partial: bool
    not_before_from: str | None
    not_before_to: str | None


@dataclass(frozen=True, slots=True)
class UnwalkedRange:
    start: int
    end: int
    reason: str


@dataclass(frozen=True, slots=True)
class _ParsedWindow:
    start: int
    end: int
    partial: bool
    not_before_from: str | None
    not_before_to: str | None


@dataclass(frozen=True, slots=True)
class Verdict:
    """The grade for one issuer, log and window, carrying every curve count it was given."""

    issuer: IssuerRef
    log: LogRef
    window: GradeWindow
    walk: str
    unwalked: tuple[UnwalkedRange, ...]
    curve_counts: Mapping[str, int]
    unscreenable: Mapping[str, int]
    curves: tuple[CurveGrade, ...]
    limits: tuple[str, ...]

    def for_curve(self, curve: str) -> CurveGrade:
        """The row for `curve`. A missing name was not part of this grade."""
        for row in self.curves:
            if row.curve == curve:
                return row
        raise KeyError(curve)

    def document(self) -> dict[str, Any]:
        """The `certledger.leaf-coverage/1` object. Unknown keys, including a key verdict, are absent."""
        head = self.log.head
        return {
            "schema": SCHEMA,
            "issuer": {
                "spki_sha256": self.issuer.spki_sha256,
                "authenticated": self.issuer.authenticated,
            },
            "log": {
                "log_id": self.log.log_id,
                "origin": self.log.origin,
                "head": None
                if head is None
                else {
                    "tree_size": head.tree_size,
                    "root_hash": head.root_hash,
                    "timestamp": head.timestamp,
                },
            },
            "window": {
                "start": self.window.start,
                "end": self.window.end,
                "partial": self.window.partial,
                "not_before_from": self.window.not_before_from,
                "not_before_to": self.window.not_before_to,
            },
            "walk": self.walk,
            "unwalked": [
                {"start": item.start, "end": item.end, "reason": item.reason}
                for item in self.unwalked
            ],
            "curve_counts": dict(self.curve_counts),
            "unscreenable": dict(self.unscreenable),
            "curves": [
                {
                    "curve": row.curve,
                    "count": row.count,
                    "covered": row.covered,
                    "reason": row.reason,
                }
                for row in self.curves
            ],
            "limits": list(self.limits),
        }


def grade(
    issuer: Mapping[str, Any],
    log: Mapping[str, Any],
    window: Mapping[str, Any],
    curve_counts: Mapping[str, int],
    *,
    gaps: Sequence[Mapping[str, Any]] = (),
    coverage: Mapping[str, Any] | None = None,
    unscreenable: Mapping[str, int] | None = None,
) -> Verdict:
    """Grade one issuer in one log over one window.

    `issuer` is `spki_sha256` and `authenticated` (true only when attribution proved that SPKI).
    `log` is `log_id`, `origin`, and `head` (`tree_size`, `root_hash`, `timestamp`) or null.
    `window` is the half-open index span `start`/`end` under that head, optionally
    `not_before_from` and `not_before_to`, and `partial` when the caller already knows the
    window is not a finished walk. `curve_counts` names both `P-256` and `P-384`. `gaps` are
    unwalked index ranges. `coverage` is one `certledger.coverage-index/1` log row; a row that
    is not complete downgrades the grade, and so does any gap. `unscreenable` counts classes the
    screener cannot read.

    The result is unwalked when the caller passes gaps, a partial or short window, an empty tree,
    or a coverage-index row that is not complete. An unscreened curve is not covered. P-384 is
    covered only when the walk is complete and its count is greater than zero.
    """
    issuer_ref = _parse_issuer(issuer)
    log_ref = _parse_log(log)
    parsed = _parse_window(window, log_ref.head)
    counts = _parse_counts(curve_counts, COUNTED_CURVES, "curve_counts")
    extra = _parse_counts(unscreenable or {}, UNSCREENABLE, "unscreenable")
    caller_gaps = _parse_gaps(gaps, log_ref.head)
    coverage_gaps, downgrade = _parse_coverage(coverage, log_ref)
    ranges = _label_unwalked(log_ref.head, parsed.start, parsed.end, caller_gaps + coverage_gaps)
    partial = parsed.partial or downgrade or _short_span(log_ref.head, parsed.start, parsed.end)
    walk = _walk_state(log_ref.head, partial, parsed.start, parsed.end, ranges)
    rows = _curve_rows(walk, counts, extra)
    return Verdict(
        issuer=issuer_ref,
        log=log_ref,
        window=GradeWindow(
            parsed.start,
            parsed.end,
            partial,
            parsed.not_before_from,
            parsed.not_before_to,
        ),
        walk=walk,
        unwalked=ranges,
        curve_counts=MappingProxyType(counts),
        unscreenable=MappingProxyType(extra),
        curves=rows,
        limits=LIMITS,
    )


def render(doc: Mapping[str, Any]) -> str:
    """Byte-stable text: sorted keys, two-space indent, ASCII, one trailing newline."""
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def validate(doc: Any) -> list[str]:
    """Every way `doc` is not a well-formed `certledger.leaf-coverage/1`. Empty means it is.

    Hostile input never raises. A key such as `weak`, `strong` or `no_weak_keys` is refused.
    `walk`, `window.partial`, `covered` and `reason` are recomputed, so a document cannot call a
    partial window complete or an unscreened curve covered.
    """
    if not isinstance(doc, Mapping):
        return [f"document is {type(doc).__name__}, not an object"]
    problems = _forbidden(doc, "document")
    if doc.get("schema") != SCHEMA:
        return [*problems, f"schema is {doc.get('schema')!r}, not {SCHEMA!r}"]
    problems.extend(_unknown("document", doc, _DOC_KEYS))
    problems.extend(_check_issuer(doc.get("issuer")))
    head, head_problems = _check_log(doc.get("log"))
    problems.extend(head_problems)
    window, window_problems = _check_window(doc.get("window"))
    problems.extend(window_problems)
    ranges, range_problems = _check_ranges(doc.get("unwalked"))
    problems.extend(range_problems)
    counts, count_problems = _check_count_map(
        doc.get("curve_counts"), COUNTED_CURVES, "curve_counts"
    )
    problems.extend(count_problems)
    extra, extra_problems = _check_count_map(doc.get("unscreenable"), UNSCREENABLE, "unscreenable")
    problems.extend(extra_problems)
    problems.extend(_check_curves_shape(doc.get("curves")))
    if doc.get("walk") not in WALK:
        problems.append(f"walk {doc.get('walk')!r} is not one of {WALK}")
    limits = doc.get("limits")
    if limits != list(LIMITS):
        problems.append("limits is not the grade's own limit text")
    if problems or window is None or counts is None or extra is None:
        return problems
    start, end, partial, _low, _high = window
    if head is not None and head[0] == 0 and (start, end) != (0, 0):
        problems.append("an empty tree has window [0, 0)")
    if head is None and (start, end) != (0, 0):
        problems.append("no head, so the window is [0, 0)")
    if head is None and ranges:
        problems.append("no head, so no range can be stated")
    if (head is None or (head is not None and head[0] == 0)) and partial:
        problems.append("a missing or empty head is not a partial window")
    if _short_span(_head_view(head), start, end) and not partial:
        problems.append("window.partial is false but the window is not the whole signed tree")
    problems.extend(_check_range_geometry(head, start, end, ranges))
    if problems:
        return problems
    expected = _walk_state(_head_view(head), partial, start, end, ranges)
    if doc.get("walk") != expected:
        problems.append(f"walk is {doc.get('walk')!r}, but the window and ranges say {expected!r}")
        return problems
    problems.extend(_check_curve_rows(doc["curves"], expected, counts, extra))
    return problems


def _head_view(head: tuple[int, str, int] | None) -> LogHead | None:
    if head is None:
        return None
    return LogHead(head[0], head[1], head[2])


def _walk_state(
    head: LogHead | None,
    partial: bool,
    start: int,
    end: int,
    ranges: Sequence[UnwalkedRange] | Sequence[tuple[int, int, str]],
) -> str:
    """`complete` only for a whole non-empty tree with no downgrade and no unwalked index."""
    if head is None:
        return "no-head"
    if head.tree_size > 0 and not partial and not ranges and start == 0 and end == head.tree_size:
        return "complete"
    return "unwalked"


def _short_span(head: LogHead | None, start: int, end: int) -> bool:
    return head is not None and head.tree_size > 0 and (start != 0 or end != head.tree_size)


def _curve_outcome(walk: str, curve: str, count: int) -> tuple[bool, str]:
    """Covered only for a complete walk of P-384 keys the screener can actually read."""
    if walk == "no-head":
        return False, "no-head"
    if walk != "complete":
        return False, "unwalked"
    if curve not in SCREENER_CURVES:
        return False, "unscreened"
    if count <= 0:
        return False, "not-on-curve"
    return True, "screener-reads"


def _curve_rows(
    walk: str, counts: Mapping[str, int], extra: Mapping[str, int]
) -> tuple[CurveGrade, ...]:
    rows: list[CurveGrade] = []
    for name in (*COUNTED_CURVES, *UNSCREENABLE):
        if name in counts:
            count = counts[name]
        elif name in extra:
            count = extra[name]
        else:
            continue
        covered, reason = _curve_outcome(walk, name, count)
        rows.append(CurveGrade(name, count, covered, reason))
    return tuple(rows)


def _label_unwalked(
    head: LogHead | None,
    start: int,
    end: int,
    gaps: Sequence[tuple[int, int, str]],
) -> tuple[UnwalkedRange, ...]:
    if head is None or head.tree_size == 0:
        if gaps:
            raise ValueError("a gap needs a non-empty signed tree")
        return ()
    _disjoint(gaps)
    points = {0, head.tree_size, start, end}
    for lo, hi, _reason in gaps:
        points.add(lo)
        points.add(hi)
    pieces: list[tuple[int, int, str]] = []
    for lo, hi in itertools.pairwise(sorted(points)):
        if lo >= hi:
            continue
        reason = next((item[2] for item in gaps if item[0] <= lo < item[1]), None)
        in_window = start <= lo and hi <= end
        if reason is None and in_window:
            continue
        chosen = reason if reason is not None else "partial-window"
        if pieces and pieces[-1][1] == lo and pieces[-1][2] == chosen:
            pieces[-1] = (pieces[-1][0], hi, chosen)
        else:
            pieces.append((lo, hi, chosen))
    return tuple(UnwalkedRange(*piece) for piece in pieces)


def _disjoint(gaps: Sequence[tuple[int, int, str]]) -> None:
    ordered = sorted(gaps)
    for (left_start, left_end, _), (right_start, right_end, _) in itertools.pairwise(ordered):
        if right_start < left_end:
            raise ValueError(
                f"unwalked ranges overlap: [{left_start}, {left_end}) and [{right_start}, {right_end})"
            )


def _parse_issuer(value: Mapping[str, Any]) -> IssuerRef:
    raw = _object(value, "issuer")
    _exact(raw, _ISSUER_KEYS, "issuer")
    if not _hex(raw.get("spki_sha256")):
        raise ValueError("issuer.spki_sha256 is not 64 lowercase hex digits")
    if not isinstance(raw.get("authenticated"), bool):
        raise ValueError("issuer.authenticated must say whether attribution proved this SPKI")
    return IssuerRef(raw["spki_sha256"], raw["authenticated"])


def _parse_log(value: Mapping[str, Any]) -> LogRef:
    raw = _object(value, "log")
    _exact(raw, _LOG_KEYS, "log")
    if not _hex(raw.get("log_id")):
        raise ValueError("log.log_id is not 64 lowercase hex digits")
    origin = raw.get("origin")
    if not isinstance(origin, str) or origin.strip() == "" or origin != origin.strip():
        raise ValueError("log.origin is not a non-empty string")
    if origin.endswith("/"):
        raise ValueError("log.origin has a trailing slash")
    return LogRef(raw["log_id"], origin, _parse_head(raw.get("head")))


def _parse_head(value: object) -> LogHead | None:
    if value is None:
        return None
    raw = _object(value, "log.head")
    _exact(raw, _HEAD_KEYS, "log.head")
    size = _whole(raw.get("tree_size"))
    if size is None:
        raise ValueError("log.head.tree_size is not an integer >= 0")
    if not _hex(raw.get("root_hash")):
        raise ValueError("log.head.root_hash is not 64 lowercase hex digits")
    timestamp = _whole(raw.get("timestamp"))
    if timestamp is None:
        raise ValueError("log.head.timestamp is not an integer >= 0")
    return LogHead(size, raw["root_hash"], timestamp)


def _parse_window(value: Mapping[str, Any], head: LogHead | None) -> _ParsedWindow:
    raw = _object(value, "window")
    unknown = sorted(str(key) for key in raw if str(key) not in _WINDOW_KEYS)
    if unknown:
        raise ValueError(f"window: unknown key {unknown[0]!r}")
    if "start" not in raw or "end" not in raw:
        raise ValueError("window needs start and end")
    start, end = _whole(raw.get("start")), _whole(raw.get("end"))
    if start is None or end is None:
        raise ValueError("window start and end are not integers >= 0")
    partial = raw.get("partial", False)
    if not isinstance(partial, bool):
        raise ValueError("window.partial is not true or false")
    low, high = _parse_not_before(raw)
    tree = 0 if head is None else head.tree_size
    if head is None or tree == 0:
        if (start, end) != (0, 0) or partial:
            raise ValueError("without a non-empty head the window is [0, 0) and is not partial")
    elif not (0 <= start < end <= tree):
        raise ValueError(f"window [{start}, {end}) is outside the signed tree of {tree}")
    return _ParsedWindow(start, end, partial, low, high)


def _parse_not_before(raw: Mapping[str, Any]) -> tuple[str | None, str | None]:
    present = "not_before_from" in raw or "not_before_to" in raw
    if not present:
        return None, None
    low, high = raw.get("not_before_from"), raw.get("not_before_to")
    if (
        not isinstance(low, str)
        or not isinstance(high, str)
        or _stamp(low) is None
        or _stamp(high) is None
    ):
        raise ValueError("window not_before_from and not_before_to are YYYY-MM-DDTHH:MM:SSZ")
    if low >= high:
        raise ValueError("window.not_before_from is not before not_before_to")
    return low, high


def _parse_counts(value: Mapping[str, int], allowed: tuple[str, ...], where: str) -> dict[str, int]:
    raw = _object(value, where)
    unknown = sorted(str(key) for key in raw if str(key) not in allowed)
    if unknown:
        raise ValueError(f"{where}: {unknown[0]!r} is not one of {allowed}")
    if where == "curve_counts":
        missing = [name for name in allowed if name not in raw]
        if missing:
            raise ValueError(
                "curve_counts must name P-256 and P-384; a missing curve can be read as a count of zero"
            )
    parsed: dict[str, int] = {}
    for name in allowed:
        if name not in raw:
            continue
        count = _whole(raw[name])
        if count is None:
            raise ValueError(f"{where}[{name!r}] is not a non-negative integer")
        parsed[name] = count
    return parsed


def _parse_gaps(
    gaps: Sequence[Mapping[str, Any]], head: LogHead | None
) -> tuple[tuple[int, int, str], ...]:
    if not isinstance(gaps, Sequence) or isinstance(gaps, (str, bytes)):
        raise ValueError("gaps is not a list")
    parsed = tuple(_parse_gap(gap, index, head) for index, gap in enumerate(gaps))
    if parsed and (head is None or head.tree_size == 0):
        raise ValueError("a gap needs a non-empty signed tree")
    return parsed


def _parse_gap(gap: object, index: int, head: LogHead | None) -> tuple[int, int, str]:
    where = f"gaps[{index}]"
    raw = _object(gap, where)
    _exact(raw, _RANGE_KEYS, where)
    start, end = _whole(raw.get("start")), _whole(raw.get("end"))
    reason = raw.get("reason")
    if start is None or end is None or start >= end:
        raise ValueError(f"{where} is not a half-open range")
    if not isinstance(reason, str) or reason not in RANGE_REASONS:
        raise ValueError(f"{where}.reason is not one of {RANGE_REASONS}")
    tree = 0 if head is None else head.tree_size
    if start < 0 or end > tree:
        raise ValueError(f"{where} [{start}, {end}) lies outside the signed tree")
    return start, end, reason


def _parse_coverage(
    coverage: Mapping[str, Any] | None, log: LogRef
) -> tuple[tuple[tuple[int, int, str], ...], bool]:
    """Unwalked ranges copied from a coverage-index log row, and whether that row downgrades."""
    if coverage is None:
        return (), False
    raw = _object(coverage, "coverage")
    if raw.get("schema") == "certledger.coverage-index/1" or "logs" in raw:
        raise ValueError("coverage is one coverage-index log row, not the whole document")
    missing = sorted(_COVERAGE_KEYS - set(map(str, raw)))
    if missing:
        raise ValueError(f"coverage is missing {missing[0]}")
    if raw.get("log_id") != log.log_id:
        raise ValueError("coverage.log_id is a different log")
    if raw.get("origin") != log.origin:
        raise ValueError("coverage.origin is a different origin")
    _same_head(raw.get("head"), log.head)
    tree = 0 if log.head is None else log.head.tree_size
    held = _parse_held(raw.get("held"), tree)
    unwalked = _parse_coverage_unwalked(raw.get("unwalked"), tree)
    _tile(tree, held, unwalked)
    claimed = _coverage_claims_complete(raw, tree, held, unwalked)
    if log.head is None:
        if raw.get("state") != "no-head":
            raise ValueError("coverage.state disagrees with a missing head")
        return (), False
    return unwalked, not claimed


def _same_head(value: object, head: LogHead | None) -> None:
    if head is None:
        if value is not None:
            raise ValueError("coverage.head is set for a log graded without a head")
        return
    raw = _object(value, "coverage.head")
    size = _whole(raw.get("tree_size"))
    if size != head.tree_size or raw.get("root_hash") != head.root_hash:
        raise ValueError("coverage.head is a different signed tree")


def _coverage_claims_complete(
    raw: Mapping[str, Any],
    tree: int,
    held: Sequence[tuple[int, int]],
    unwalked: Sequence[tuple[int, int, str]],
) -> bool:
    state = raw.get("state")
    complete = raw.get("complete")
    conflicted = raw.get("conflicted")
    if not isinstance(complete, bool) or not isinstance(conflicted, bool):
        raise ValueError("coverage complete and conflicted are booleans")
    if state not in {"no-head", "unwalked", "partial", "complete"}:
        raise ValueError(f"coverage.state {state!r} is not a coverage-index state")
    looks = (
        tree > 0
        and state == "complete"
        and complete is True
        and conflicted is False
        and not unwalked
        and list(held) == [(0, tree)]
    )
    if (state == "complete" or complete is True) and not looks:
        raise ValueError(
            "coverage row claims complete without the whole tree held and no unwalked range"
        )
    if conflicted and state == "complete":
        raise ValueError("coverage row is both conflicted and complete")
    return looks


def _parse_held(value: object, tree: int) -> tuple[tuple[int, int], ...]:
    if not isinstance(value, list):
        raise ValueError("coverage.held is not a list")
    spans: list[tuple[int, int]] = []
    for index, item in enumerate(value):
        if not isinstance(item, (list, tuple)) or len(item) != 2:
            raise ValueError(f"coverage.held[{index}] is not [start, end]")
        start, end = _whole(item[0]), _whole(item[1])
        if start is None or end is None or not (0 <= start < end <= tree):
            raise ValueError(f"coverage.held[{index}] lies outside the signed tree")
        spans.append((start, end))
    return tuple(spans)


def _parse_coverage_unwalked(value: object, tree: int) -> tuple[tuple[int, int, str], ...]:
    if not isinstance(value, list):
        raise ValueError("coverage.unwalked is not a list")
    spans: list[tuple[int, int, str]] = []
    for index, item in enumerate(value):
        raw = _object(item, f"coverage.unwalked[{index}]")
        start, end = _whole(raw.get("start")), _whole(raw.get("end"))
        reason = raw.get("reason")
        if start is None or end is None or not (0 <= start < end <= tree):
            raise ValueError(f"coverage.unwalked[{index}] lies outside the signed tree")
        if not isinstance(reason, str) or reason not in COVERAGE_RANGE_REASONS:
            raise ValueError(f"coverage.unwalked[{index}].reason is not a coverage-index reason")
        spans.append((start, end, reason))
    return tuple(spans)


def _tile(
    tree: int,
    held: Sequence[tuple[int, int]],
    unwalked: Sequence[tuple[int, int, str]],
) -> None:
    spans = sorted([*held, *[(start, end) for start, end, _reason in unwalked]])
    cursor = 0
    for start, end in spans:
        if start != cursor or end <= start:
            raise ValueError("coverage held and unwalked do not tile the signed tree")
        cursor = end
    if cursor != tree:
        raise ValueError("coverage held and unwalked do not tile the signed tree")


def _object(value: object, where: str) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise ValueError(f"{where} is not an object")
    return value


def _exact(value: Mapping[str, Any], allowed: frozenset[str], where: str) -> None:
    unknown = sorted(str(key) for key in value if str(key) not in allowed)
    missing = sorted(allowed - {str(key) for key in value})
    if unknown:
        raise ValueError(f"{where}: unknown key {unknown[0]!r}")
    if missing:
        raise ValueError(f"{where}: missing {missing[0]}")


def _whole(value: object) -> int | None:
    """A non-negative integer. A bool is not a count."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _hex(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _stamp(value: str) -> bool:
    if _STAMP.fullmatch(value) is None:
        return False
    try:
        datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _forbidden(value: object, where: str) -> list[str]:
    problems: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key) in _FORBIDDEN_KEYS:
                problems.append(f"{where}: key {key!r} is a key verdict and is not stored")
            problems.extend(_forbidden(item, f"{where}.{key}"))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            problems.extend(_forbidden(item, f"{where}[{index}]"))
    return problems


def _unknown(where: str, value: Mapping[str, Any], allowed: frozenset[str]) -> list[str]:
    return [
        f"{where}: unknown key {key!r}" for key in sorted(map(str, value)) if key not in allowed
    ]


def _check_issuer(value: object) -> list[str]:
    if not isinstance(value, dict):
        return ["issuer is not an object"]
    problems = _unknown("issuer", value, _ISSUER_KEYS)
    if not _hex(value.get("spki_sha256")):
        problems.append("issuer.spki_sha256 is not 64 lowercase hex digits")
    if not isinstance(value.get("authenticated"), bool):
        problems.append("issuer.authenticated must say whether attribution proved this SPKI")
    return problems


def _check_log(value: object) -> tuple[tuple[int, str, int] | None, list[str]]:
    if not isinstance(value, dict):
        return None, ["log is not an object"]
    problems = _unknown("log", value, _LOG_KEYS)
    if "head" not in value:
        problems.append("log: missing head")
    if not _hex(value.get("log_id")):
        problems.append("log.log_id is not 64 lowercase hex digits")
    origin = value.get("origin")
    if not isinstance(origin, str) or origin == "" or origin.endswith("/"):
        problems.append("log.origin is not a non-empty origin without a trailing slash")
    head = value.get("head")
    if head is None:
        return None, problems
    if not isinstance(head, dict):
        return None, [*problems, "log.head is neither null nor an object"]
    problems.extend(_unknown("log.head", head, _HEAD_KEYS))
    size = _whole(head.get("tree_size"))
    timestamp = _whole(head.get("timestamp"))
    if size is None or timestamp is None or not _hex(head.get("root_hash")):
        problems.append("log.head needs tree_size, root_hash and timestamp")
        return None, problems
    return (size, head["root_hash"], timestamp), problems


def _check_window(
    value: object,
) -> tuple[tuple[int, int, bool, str | None, str | None] | None, list[str]]:
    if not isinstance(value, dict):
        return None, ["window is not an object"]
    problems = _unknown("window", value, _WINDOW_KEYS)
    missing = sorted(_WINDOW_KEYS - set(map(str, value)))
    if missing:
        problems.append(f"window: missing {', '.join(missing)}")
    start, end = _whole(value.get("start")), _whole(value.get("end"))
    partial = value.get("partial")
    if start is None or end is None or start > end:
        problems.append("window start and end are not a half-open range")
    if not isinstance(partial, bool):
        problems.append("window.partial is not true or false")
    low, high = value.get("not_before_from"), value.get("not_before_to")
    if (low is None) != (high is None):
        problems.append("window not_before_from and not_before_to are both set or both null")
    elif low is not None:
        if (
            not isinstance(low, str)
            or not isinstance(high, str)
            or not _stamp(low)
            or not _stamp(high)
        ):
            problems.append("window not_before_from and not_before_to are YYYY-MM-DDTHH:MM:SSZ")
        elif low >= high:
            problems.append("window.not_before_from is not before not_before_to")
    if problems or start is None or end is None or not isinstance(partial, bool):
        return None, problems
    return (
        start,
        end,
        partial,
        low if isinstance(low, str) else None,
        high if isinstance(high, str) else None,
    ), problems


def _check_ranges(value: object) -> tuple[tuple[UnwalkedRange, ...], list[str]]:
    if not isinstance(value, list):
        return (), ["unwalked is not a list"]
    problems: list[str] = []
    ranges: list[UnwalkedRange] = []
    for index, item in enumerate(value):
        where = f"unwalked[{index}]"
        if not isinstance(item, dict):
            problems.append(f"{where} is not an object")
            continue
        problems.extend(_unknown(where, item, _RANGE_KEYS))
        start, end = _whole(item.get("start")), _whole(item.get("end"))
        reason = item.get("reason")
        if start is None or end is None or start >= end:
            problems.append(f"{where} is not a half-open range")
            continue
        if not isinstance(reason, str) or reason not in RANGE_REASONS:
            problems.append(f"{where}.reason is not one of {RANGE_REASONS}")
            continue
        ranges.append(UnwalkedRange(start, end, reason))
    return tuple(ranges), problems


def _check_range_geometry(
    head: tuple[int, str, int] | None,
    start: int,
    end: int,
    ranges: Sequence[UnwalkedRange],
) -> list[str]:
    if head is None:
        return []
    tree = head[0]
    problems: list[str] = []
    previous = 0
    for index, item in enumerate(ranges):
        if item.start < previous or item.end > tree:
            problems.append(
                f"unwalked[{index}] is unsorted, overlapping, or outside the signed tree"
            )
        previous = max(previous, item.end)
        if item.reason == "partial-window" and item.start < end and start < item.end:
            problems.append(
                f"unwalked[{index}] is labelled partial-window inside the graded window"
            )
    if tree > 0 and not _span_covered(ranges, 0, start):
        problems.append("indices before the window are unlabelled")
    if tree > 0 and not _span_covered(ranges, end, tree):
        problems.append("indices after the window are unlabelled")
    return problems


def _span_covered(ranges: Sequence[UnwalkedRange], lo: int, hi: int) -> bool:
    if lo >= hi:
        return True
    cursor = lo
    for item in sorted(ranges, key=lambda row: (row.start, row.end)):
        if item.end <= cursor:
            continue
        if item.start > cursor:
            return False
        cursor = item.end
        if cursor >= hi:
            return True
    return cursor >= hi


def _check_count_map(
    value: object, allowed: tuple[str, ...], where: str
) -> tuple[dict[str, int] | None, list[str]]:
    if not isinstance(value, dict):
        return None, [f"{where} is not an object"]
    problems: list[str] = []
    if where == "curve_counts" and set(map(str, value)) != set(allowed):
        problems.append(f"{where} must name exactly {allowed}")
    else:
        problems.extend(
            f"{where}: {key!r} is not one of {allowed}"
            for key in sorted(map(str, value))
            if key not in allowed
        )
    parsed: dict[str, int] = {}
    for key, count in value.items():
        whole = _whole(count)
        if whole is None:
            problems.append(f"{where}[{key!r}] is not a non-negative integer")
        elif str(key) in allowed:
            parsed[str(key)] = whole
    if problems:
        return None, problems
    return parsed, []


def _check_curves_shape(value: object) -> list[str]:
    if not isinstance(value, list):
        return ["curves is not a list"]
    problems: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            problems.append(f"curves[{index}] is not an object")
            continue
        problems.extend(_unknown(f"curves[{index}]", item, _CURVE_KEYS))
        if not isinstance(item.get("covered"), bool):
            problems.append(f"curves[{index}].covered is not true or false")
    return problems


def _check_curve_rows(
    value: object,
    walk: str,
    counts: Mapping[str, int],
    extra: Mapping[str, int],
) -> list[str]:
    if not isinstance(value, list):
        return ["curves is not a list"]
    expected = _curve_rows(walk, counts, extra)
    got: list[tuple[str, int, bool, str]] = []
    problems: list[str] = []
    for index, item in enumerate(value):
        if not isinstance(item, dict):
            return problems
        curve = item.get("curve")
        count = _whole(item.get("count"))
        covered = item.get("covered")
        reason = item.get("reason")
        if not isinstance(curve, str) or count is None or not isinstance(covered, bool):
            problems.append(f"curves[{index}] is not a curve grade")
            continue
        if reason not in CURVE_REASONS:
            problems.append(f"curves[{index}].reason {reason!r} is not one of {CURVE_REASONS}")
        got.append((curve, count, covered, str(reason)))
    wanted = [(row.curve, row.count, row.covered, row.reason) for row in expected]
    if got != wanted:
        problems.append(
            "curves disagree with walk and the counts: an unwalked range, a partial window, "
            "a zero P-384 count, or any curve but P-384 stays uncovered"
        )
    return problems
