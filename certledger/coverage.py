"""`cl.coverage-index`: per log, what was inspected under which signed head, and what was not.

This writes `certledger.coverage-index/1`, the artifact trustatlas's `ta.consume_index` reads instead of
certledger's store. `docs/coverage-index-1.md` is the schema in prose; `validate` is the schema in code, and
when they disagree `validate` is right.

**What "inspected" means.** RFC 9162 section 8.2 paragraph 2: a monitor "MUST at least inspect every new
entry in every log it watches". Paragraph 4 gives the full-log procedure: fetch the STH, verify its
signature, "Fetch all the entries in the tree corresponding to the STH" (section 5.6), and "Confirm that the
tree made from the fetched entries produces the same hash as that in the STH" (RFC9162§8.2¶4, steps 1-5). So a
log row here is inspected *completely* only when the stored leaves' Merkle Tree Hash equals the signed root,
which is `WalkReport.complete`'s rule and `EntryStore.root_hash`'s arithmetic. A count of entries is never
that: section 5.6 paragraph 3 says the entries are unsigned and are verified "by constructing the Merkle Tree
Hash corresponding to a retrieved STH" (RFC9162§5.6¶3, ¶11).

**An unread range is unwalked, never absent.** Section 5.6 paragraphs 7-9 let a log answer short (a cap, ¶8),
partially (¶7) or with an empty array under skew (¶9), so a range a walk did not hold says nothing about what
the log contains. Every position under the head is in exactly one range: `held`, or `unwalked` with a reason
class. The classes come from `walk.GapState` and `availability.classify` (section 5 paragraphs 12-13 separate
500/503 from 4xx), plus `unfetched` for a position no recorded request asked for.

**Absence is derived, and False today.** `may_claim_absent` is `complete` and at least two independent path
classes (trust model I5: "A single acquisition path may never support a 'certificate is not in the log'
claim"). One `WalkReport` is one walk through one fetcher, so this producer counts one path class per recorded
walk, and `cl.multi-path` - the only thing that could supply a second - is open. This is stricter than
`WalkReport.may_claim_absent`, which lets the root hash alone support absence, and it agrees with
`hostevidence._coverage`; the owner ratifies which reading the published contract takes.

**Limits are stated, not implied.** Unlogged issuance is invisible to CT by construction (trust model section
9, invariant 8), and the index speaks only for the logs it lists.

Nothing here reaches the network or reads a wall clock; `render` is byte-stable.
"""

from __future__ import annotations

import bisect
import itertools
import json
import re
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from typing import Any

from .availability import FailureClass, classify
from .entries import EntryStore
from .heads import HeadRecord
from .keys import LogPin
from .logparams import LogParameterBook
from .walk import Gap, GapState, WalkReport

__all__ = ["LIMITS", "REASONS", "SCHEMA", "STATES", "document", "render", "validate"]

SCHEMA = "certledger.coverage-index/1"

# Why a position under the head is not held. Each is an absence of fetch, never an absence of entry.
REASONS = (
    "unfetched",  # no recorded request asked for it
    "budget",  # GapState.BUDGET: this monitor stopped
    "transient",  # RFC9162§5¶12: 500 or 503
    "refused",  # RFC9162§5¶13: 4xx
    "unreachable",  # a failed fetch with no status that says which (FailureClass.UNKNOWN)
    "empty-within-tree",  # RFC9162§5.6¶9: an empty array inside the signed tree
    "conflict",  # GapState.CONFLICT: the log re-served a position with different bytes
)

STATES = ("no-head", "unwalked", "partial", "complete")

MIN_PATH_CLASSES_FOR_ABSENCE = 2

LIMITS = (
    "unlogged issuance is invisible to CT by construction: this index never covers 'all certificates' "
    "(trust model section 9, invariant 8)",
    "only the logs listed here are described; a certificate in an unlisted log is outside this index",
    "an unwalked range is unread, not empty: a log may answer short, partially or with nothing under skew "
    "(RFC 9162 section 5.6 paragraphs 7-9)",
    "complete means the stored leaves' Merkle Tree Hash equals the signed root (RFC 9162 section 8.2 "
    "paragraph 4, step 5); no count of entries is ever read as completeness",
    "absence needs a complete walk on at least two independent path classes (trust model I5); "
    "cl.multi-path is open, so may_claim_absent is false in every row this producer writes",
    "coverage is stated under the head named in each row; entries the log added after that head are "
    "not described",
)


@dataclass(frozen=True, slots=True)
class _Label:
    reason: str
    detail: str
    path_id: str | None
    vantage: str | None
    status: int | None


def _reason(gap: Gap) -> str:
    if gap.state is GapState.BUDGET:
        return "budget"
    if gap.state is GapState.CONFLICT:
        return "conflict"
    return {
        FailureClass.TRANSIENT: "transient",
        FailureClass.REFUSED: "refused",
        FailureClass.EMPTY_WITHIN_TREE: "empty-within-tree",
        FailureClass.UNKNOWN: "unreachable",
    }[classify(gap)]


def _label(gap: Gap) -> _Label:
    receipt = gap.receipt
    return _Label(
        reason=_reason(gap),
        detail=gap.reason or gap.state.value,
        path_id=None if receipt is None else receipt.path_id,
        vantage=None if receipt is None else receipt.vantage,
        status=None if receipt is None else receipt.status,
    )


def _runs(positions: Iterable[int], size: int) -> list[tuple[int, int]]:
    """Held positions below `size` as sorted half-open runs."""
    runs: list[tuple[int, int]] = []
    for index in sorted(p for p in positions if 0 <= p < size):
        if runs and runs[-1][1] == index:
            runs[-1] = (runs[-1][0], index + 1)
        elif not runs or runs[-1][1] < index:
            runs.append((index, index + 1))
    return runs


def _partition(
    size: int, held: list[tuple[int, int]], gaps: tuple[Gap, ...], unfetched: str
) -> list[dict[str, Any]]:
    """Every position in [0, size) not held, labelled by the first gap covering it, else `unfetched`.

    Interval arithmetic over the boundaries, not a loop over positions: a real head is billions of entries.
    A gap a later pass filled is held, and held wins, because the store is what was read.
    """
    clipped = [g for g in gaps if g.start < size and g.end > 0 and g.end > g.start]
    points = {0, size}
    for start, end in held:
        points.update((start, end))
    for g in clipped:
        points.update((max(0, g.start), min(size, g.end)))
    bounds = sorted(points)
    starts = [start for start, _ in held]
    out: list[dict[str, Any]] = []
    for lo, hi in itertools.pairwise(bounds):
        at = bisect.bisect_right(starts, lo) - 1
        if at >= 0 and held[at][0] <= lo < held[at][1]:
            continue
        cover = next((g for g in clipped if g.start <= lo < g.end), None)
        label = _Label("unfetched", unfetched, None, None, None) if cover is None else _label(cover)
        row = {
            "start": lo,
            "end": hi,
            "reason": label.reason,
            "detail": label.detail,
            "path_id": label.path_id,
            "vantage": label.vantage,
            "status": label.status,
        }
        last = out[-1] if out else None
        if last is not None and last["end"] == lo and _same(last, row):
            last["end"] = hi
        else:
            out.append(row)
    return out


def _same(left: Mapping[str, Any], right: Mapping[str, Any]) -> bool:
    return all(
        left[key] == right[key] for key in ("reason", "detail", "path_id", "vantage", "status")
    )


def _final_sth(pin: LogPin, head: HeadRecord, params: LogParameterBook | None) -> bool | None:
    """Whether `head` is the Final STH (RFC9162§4.13¶2, `frozen.walk_target`); None when nobody recorded it."""
    if params is None:
        return None
    entry = params.for_pin(pin)
    if entry.final_sth is not None:
        return entry.final_sth.same_tree(head.tree_size, head.root_hash)
    return False if entry.frozen is False else None


def _state(head: object, held: list[Any], complete: bool) -> str:
    if head is None:
        return "no-head"
    if complete:
        return "complete"
    return "partial" if held else "unwalked"


def _row(
    pin: LogPin,
    head: HeadRecord | None,
    store: EntryStore,
    walk: WalkReport | None,
    params: LogParameterBook | None,
) -> dict[str, Any]:
    conflicted = walk is not None and walk.conflicted
    path_classes = 0 if walk is None else 1
    base: dict[str, Any] = {
        "log_id": pin.log_id.hex(),
        "origin": pin.origin.rstrip("/"),
        "conflicted": conflicted,
        "absence_basis": {"independent_path_classes": path_classes},
    }
    if head is None:
        return {
            **base,
            "head": None,
            "held": [],
            "unwalked": [],
            "held_root_hash": None,
            "complete": False,
            "may_claim_absent": False,
            "state": "no-head",
        }
    size = head.tree_size
    held = _runs(store.positions(pin.log_id), size)
    root = store.root_hash(pin.log_id)
    # walk.py's rule: no conflict, and the stored leaves' tree hash is the signed root. The hash is over
    # everything held for this log, so leaves past the head make it a different tree and it does not match.
    complete = not conflicted and root is not None and root == head.root_hash
    gaps = () if walk is None else walk.gaps
    unfetched = (
        "no walk is recorded for this log"
        if walk is None
        else f"not requested by the recorded walk (to tree size {walk.tree_size})"
    )
    return {
        **base,
        "head": {
            "tree_size": size,
            "root_hash": head.root_hash.hex(),
            "timestamp": head.timestamp,
            "bootstrap": head.bootstrap,
            "final_sth": _final_sth(pin, head, params),
            "path_id": head.receipt.path_id,
            "vantage": head.receipt.vantage,
            "trust_class": head.receipt.trust_class,
        },
        "held": [[start, end] for start, end in held],
        "unwalked": _partition(size, held, gaps, unfetched),
        "held_root_hash": None if root is None else root.hex(),
        "complete": complete,
        "may_claim_absent": complete and path_classes >= MIN_PATH_CLASSES_FOR_ABSENCE,
        "state": _state(head, held, complete),
    }


def document(
    pins: Iterable[LogPin],
    *,
    heads: Mapping[bytes, HeadRecord],
    store: EntryStore,
    walks: Mapping[bytes, WalkReport],
    params: LogParameterBook | None = None,
) -> dict[str, Any]:
    """The `certledger.coverage-index/1` artifact for every pinned log, sorted by (log_id, origin).

    `heads` maps a log_id to the accepted head coverage is stated under (the walk target: `frozen.walk_target`
    for a frozen log). A head for another log, or a walk report for another log's head, is refused, because
    either would let a short tree read as complete.
    """
    rows = []
    for pin in pins:
        head = heads.get(pin.log_id)
        walk = walks.get(pin.log_id)
        if head is not None and head.log_id != pin.log_id:
            raise ValueError(f"head filed under {pin.log_id.hex()} is for {head.log_id.hex()}")
        if walk is not None and walk.log_id != pin.log_id:
            raise ValueError(f"walk filed under {pin.log_id.hex()} is for {walk.log_id.hex()}")
        rows.append(_row(pin, head, store, walk, params))
    rows.sort(key=lambda row: (row["log_id"], row["origin"]))
    return {"schema": SCHEMA, "limits": list(LIMITS), "logs": rows}


def render(doc: Mapping[str, Any]) -> bytes:
    """The byte-stable serialisation: sorted keys, two-space indent, ASCII, one trailing newline."""
    return (json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


_DOC_KEYS = frozenset({"schema", "limits", "logs"})
_LOG_KEYS = frozenset(
    {
        "log_id",
        "origin",
        "head",
        "held",
        "unwalked",
        "held_root_hash",
        "conflicted",
        "complete",
        "may_claim_absent",
        "absence_basis",
        "state",
    }
)
_HEAD_KEYS = frozenset(
    {
        "tree_size",
        "root_hash",
        "timestamp",
        "bootstrap",
        "final_sth",
        "path_id",
        "vantage",
        "trust_class",
    }
)
_UNWALKED_KEYS = frozenset({"start", "end", "reason", "detail", "path_id", "vantage", "status"})
_BASIS_KEYS = frozenset({"independent_path_classes"})
_HEX64 = re.compile(r"[0-9a-f]{64}")


def _is_int(value: object, low: int = 0) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= low


def _is_text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _is_hex(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _unknown(where: str, obj: Mapping[Any, Any], allowed: frozenset[str]) -> list[str]:
    return [f"{where}: unknown key {key!r}" for key in sorted(map(str, obj)) if key not in allowed]


def validate(doc: Any) -> list[str]:
    """Every way `doc` is not a well-formed `certledger.coverage-index/1`; an empty list means it is.

    Hostile input: no shape raises, an unknown key is refused rather than ignored, and every derived field
    (`complete`, `may_claim_absent`, `state`) is recomputed from the fields it derives from, so a producer
    cannot assert completeness or absence the ranges and hashes do not support.
    """
    if not isinstance(doc, Mapping):
        return [f"document is {type(doc).__name__}, not an object"]
    if doc.get("schema") != SCHEMA:
        return [f"schema is {doc.get('schema')!r}, not {SCHEMA!r}"]
    problems = _unknown("document", doc, _DOC_KEYS)
    limits = doc.get("limits")
    if not isinstance(limits, list) or not limits or not all(_is_text(item) for item in limits):
        problems.append("limits is not a non-empty list of strings")
    logs = doc.get("logs")
    if not isinstance(logs, list):
        return [*problems, "logs is not a list"]
    seen: dict[str, int] = {}
    for index, log in enumerate(logs):
        if not isinstance(log, Mapping):
            problems.append(f"log {index}: not an object")
            continue
        where = f"log {index} ({str(log.get('origin'))[:80]!r})"
        problems.extend(_check_log(where, log))
        log_id = log.get("log_id")
        if isinstance(log_id, str):
            if log_id in seen:
                problems.append(
                    f"{where}: second row for log_id {log_id[:16]} (log {seen[log_id]})"
                )
            else:
                seen[log_id] = index
    return problems


def _check_log(where: str, log: Mapping[Any, Any]) -> list[str]:
    problems = _unknown(where, log, _LOG_KEYS)
    missing = sorted(_LOG_KEYS - set(map(str, log)))
    if missing:
        return [*problems, f"{where}: missing {', '.join(missing)}"]
    if not _is_hex(log["log_id"]):
        problems.append(f"{where}: log_id is not 64 lowercase hex")
    if not _is_text(log["origin"]):
        problems.append(f"{where}: origin is not a non-empty string")
    for name in ("conflicted", "complete", "may_claim_absent"):
        if not isinstance(log[name], bool):
            problems.append(f"{where}: {name} is not true or false")
    root = log["held_root_hash"]
    if root is not None and not _is_hex(root):
        problems.append(f"{where}: held_root_hash is neither null nor 64 lowercase hex")
    basis = log["absence_basis"]
    classes: int | None = None
    if not isinstance(basis, Mapping):
        problems.append(f"{where}: absence_basis is not an object")
    else:
        problems.extend(_unknown(f"{where} absence_basis", basis, _BASIS_KEYS))
        if _is_int(basis.get("independent_path_classes")):
            classes = basis["independent_path_classes"]
        else:
            problems.append(f"{where}: independent_path_classes is not an integer >= 0")
    if not isinstance(log["state"], str) or log["state"] not in STATES:
        problems.append(f"{where}: state {log['state']!r} is not one of {STATES}")

    head = log["head"]
    size: int | None = None
    head_root: str | None = None
    if head is None:
        if log["held"] != [] or log["unwalked"] != []:
            problems.append(f"{where}: no head, so no range can be stated")
    elif not isinstance(head, Mapping):
        problems.append(f"{where}: head is neither null nor an object")
    else:
        head_problems = _check_head(where, head)
        problems.extend(head_problems)
        if not head_problems:
            size, head_root = head["tree_size"], head["root_hash"]

    held = _check_held(where, log["held"])
    unwalked = _check_unwalked(where, log["unwalked"])
    problems.extend(held[1] + unwalked[1])
    spans: list[tuple[int, int]] | None = None
    if held[0] is not None and unwalked[0] is not None:
        spans = sorted(held[0] + unwalked[0])
        if size is not None:
            problems.extend(_check_cover(where, spans, size))
    if problems:
        return problems

    # Everything is well-typed from here: recompute what is derived and refuse any disagreement.
    whole = size is not None and held[0] == ([(0, size)] if size else [])
    derived_complete = (
        head is not None
        and not log["conflicted"]
        and whole
        and root is not None
        and root == head_root
        and unwalked[0] == []
    )
    if log["complete"] and not derived_complete:
        problems.append(
            f"{where}: complete is true but the held leaves' root does not match the signed head over "
            "[0, tree_size) without a conflict"
        )
    elif derived_complete and not log["complete"]:
        problems.append(f"{where}: complete is false but every input says the walk is complete")
    if log["may_claim_absent"] and not (
        derived_complete and classes is not None and classes >= MIN_PATH_CLASSES_FOR_ABSENCE
    ):
        problems.append(
            f"{where}: may_claim_absent is true without a complete walk on two independent path "
            "classes (trust model I5)"
        )
    expected = _state(head, held[0] or [], bool(derived_complete))
    if log["state"] != expected:
        problems.append(f"{where}: state is {log['state']!r}, but the ranges say {expected!r}")
    return problems


def _check_head(where: str, head: Mapping[Any, Any]) -> list[str]:
    problems = _unknown(f"{where} head", head, _HEAD_KEYS)
    missing = sorted(_HEAD_KEYS - set(map(str, head)))
    if missing:
        return [*problems, f"{where}: head is missing {', '.join(missing)}"]
    if not _is_int(head["tree_size"]):
        problems.append(f"{where}: head tree_size is not an integer >= 0")
    if not _is_hex(head["root_hash"]):
        problems.append(f"{where}: head root_hash is not 64 lowercase hex")
    if not _is_int(head["timestamp"]):
        problems.append(f"{where}: head timestamp is not an integer >= 0")
    if not isinstance(head["bootstrap"], bool):
        problems.append(f"{where}: head bootstrap is not true or false")
    if head["final_sth"] is not None and not isinstance(head["final_sth"], bool):
        problems.append(f"{where}: head final_sth is not true, false or null")
    for name in ("path_id", "vantage", "trust_class"):
        if not _is_text(head[name]):
            problems.append(f"{where}: head receipt field {name} is missing or empty")
    return problems


def _check_held(where: str, held: object) -> tuple[list[tuple[int, int]] | None, list[str]]:
    if not isinstance(held, list):
        return None, [f"{where}: held is not a list"]
    spans: list[tuple[int, int]] = []
    problems: list[str] = []
    for index, item in enumerate(held):
        if (
            not isinstance(item, list)
            or len(item) != 2
            or not _is_int(item[0])
            or not _is_int(item[1])
            or item[0] >= item[1]
        ):
            problems.append(f"{where}: held[{index}] is not [start, end] with 0 <= start < end")
            continue
        spans.append((item[0], item[1]))
    if spans != sorted(spans):
        problems.append(f"{where}: held is not sorted by start")
    return (None if problems else spans), problems


def _check_unwalked(where: str, rows: object) -> tuple[list[tuple[int, int]] | None, list[str]]:
    if not isinstance(rows, list):
        return None, [f"{where}: unwalked is not a list"]
    spans: list[tuple[int, int]] = []
    problems: list[str] = []
    for index, row in enumerate(rows):
        at = f"{where}: unwalked[{index}]"
        if not isinstance(row, Mapping):
            problems.append(f"{at} is not an object")
            continue
        problems.extend(_unknown(at, row, _UNWALKED_KEYS))
        missing = sorted(_UNWALKED_KEYS - set(map(str, row)))
        if missing:
            problems.append(f"{at} is missing {', '.join(missing)}")
            continue
        start, end = row["start"], row["end"]
        if not _is_int(start) or not _is_int(end) or start >= end:
            problems.append(f"{at} is not a range with 0 <= start < end")
        else:
            spans.append((start, end))
        reason = row["reason"]
        if not isinstance(reason, str) or reason not in REASONS:
            problems.append(f"{at}: reason {reason!r} is not one of {REASONS}")
        if not _is_text(row["detail"]):
            problems.append(f"{at}: detail is not a non-empty string")
        for name in ("path_id", "vantage"):
            if row[name] is not None and not _is_text(row[name]):
                problems.append(f"{at}: {name} is neither null nor a non-empty string")
        status = row["status"]
        if status is not None and not (_is_int(status, 100) and status <= 599):
            problems.append(f"{at}: status {status!r} is not null or an HTTP status")
        if reason == "unfetched" and (row["path_id"] is not None or status is not None):
            problems.append(f"{at}: an unfetched range was never requested and carries no receipt")
    if spans != sorted(spans):
        problems.append(f"{where}: unwalked is not sorted by start")
    return (None if problems else spans), problems


def _check_cover(where: str, spans: list[tuple[int, int]], size: int) -> list[str]:
    """held plus unwalked, sorted, must tile [0, size) exactly: no overlap, no hole, nothing past the head."""
    cursor = 0
    for start, end in spans:
        if start < cursor:
            return [f"{where}: ranges overlap at {start}"]
        if start > cursor:
            return [f"{where}: [{cursor},{start}) is in neither held nor unwalked"]
        cursor = end
    if cursor > size:
        return [f"{where}: a range runs to {cursor}, past the head's tree size {size}"]
    if cursor < size:
        return [f"{where}: [{cursor},{size}) is in neither held nor unwalked"]
    return []
