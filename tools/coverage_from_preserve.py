"""Write one ``certledger.coverage-index/1`` from preserve cursors.

Reads ``CERTLEDGER_DATA/entries/*/cursor.json`` only for what each preserve job
has recorded (``preserve-cursor/1`` and ``preserve-tiles-cursor/1``). Shard and
tile bodies stay closed, and nothing here uses the network, so a download in
progress is left alone.

``coverage.document`` needs an ``EntryStore`` and the Merkle root of the leaves
it holds. A cursor is a resume counter, not that root, so this tool builds the
same document by hand and refuses to write it unless ``coverage.validate``
accepts it. ``coverage._partition`` is the unwalked-range builder ``document``
uses: every index under the head is held or unwalked, with no third state.

An index the cursor has not stored is unwalked with reason ``budget``. That is
the monitor stopping. It is unread, not absent, and it is never a count of
certificates the log does not hold. ``complete`` stays false: this tool does
not compute a Merkle root, and a count is not completeness.

Tile jobs do not become ``held``. ``tiles_written * 256`` is an estimate (a
partial last tile is not 256 leaves, and a tile is not re-proved into the
signed root). The span is unwalked, and its detail starts with ``estimate``,
so it is not a verified inclusion.

A tiled cursor stores the checkpoint's tree size and root hash and not the
signature timestamp a coverage head requires. That timestamp is read from the
local checkpoint file named by ``checkpoint.raw_path``, and only when the
file's tree size and root hash are the cursor's. A mismatch leaves the row
with no head rather than a head the log did not sign.
"""

from __future__ import annotations

import base64
import binascii
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT))

from ctspy.checkpoint import to_sth  # noqa: E402
from ctspy.errors import CtspyError  # noqa: E402

from certledger.coverage import LIMITS, SCHEMA, _partition, _state, render, validate  # noqa: E402
from certledger.datapath import data_root  # noqa: E402
from certledger.harvestio import HarvestFormatError, parse_log_id, preserve_receipt  # noqa: E402
from certledger.walk import Gap, GapState  # noqa: E402

# Full data tiles are 256 leaves wide (ctspy.tiles.FULL_WIDTH). Local on purpose:
# this tool must not import the tile parser or open a tile a downloader is writing.
TILE_WIDTH = 256
OUTPUT_NAME = "coverage-index-from-preserve.json"
ENTRY_SCHEMA = "certledger.preserve-cursor/1"
TILE_SCHEMA = "certledger.preserve-tiles-cursor/1"
# Fallback only. Gaps below cover every unstored index; this labels a hole if one appears.
_UNFETCHED = "not stored: no capture requested this index; unread, not absent"


@dataclass(frozen=True, slots=True)
class Summary:
    slug: str
    covered: int | None
    estimate: bool
    tree_size: int | None


def as_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def as_text(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value.strip()
    return None


def read_json(path: Path) -> object:
    """Read JSON, retrying a torn replace. A missing file is reported at once."""
    last: OSError | json.JSONDecodeError | UnicodeError | None = None
    for attempt in range(1, 4):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise
        except (OSError, json.JSONDecodeError, UnicodeError) as exc:
            last = exc
            if attempt < 3:
                time.sleep(0.05)
    if last is None:
        raise OSError(f"could not read {path}")
    raise last


def decode_root(value: object) -> bytes | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(raw) != 32:
        return None
    return raw


def kind_of(cursor: dict[str, Any]) -> str | None:
    schema = cursor.get("schema")
    if schema == ENTRY_SCHEMA:
        return "entries"
    if schema == TILE_SCHEMA:
        return "tiles"
    return None


def origin_of(kind: str, cursor: dict[str, Any]) -> str | None:
    if kind == "entries":
        text = as_text(cursor.get("origin"))
    else:
        text = as_text(cursor.get("submission_url")) or as_text(cursor.get("monitoring_url"))
    if text is None:
        return None
    return text.rstrip("/")


def head_body(kind: str, cursor: dict[str, Any]) -> dict[str, Any] | None:
    key = "head" if kind == "entries" else "checkpoint"
    body = cursor.get(key)
    if isinstance(body, dict):
        return body
    return None


def signature_accepted(kind: str, cursor: dict[str, Any]) -> bool:
    """True only when the preserve tool recorded a verified signature.

    A parsed head with ``signature_verified`` false was not accepted. Tree size
    from that object can still be printed; it is not a coverage head.
    """
    if kind == "entries":
        body = cursor.get("head")
        return isinstance(body, dict) and body.get("signature_verified") is True
    if cursor.get("checkpoint_verified") is True:
        return True
    body = cursor.get("checkpoint")
    return isinstance(body, dict) and body.get("checkpoint_verified") is True


def checkpoint_timestamp(slug_dir: Path, cursor: dict[str, Any], log_id: bytes) -> int | None:
    """The signed checkpoint timestamp, when the file matches the cursor.

    The cursor keeps tree size and root hash. The timestamp sits in the
    type-0x05 signature of the checkpoint file (``raw_path``). ``to_sth`` only
    parses that file. It does not fetch, and it does not treat a parse as a
    verification; ``checkpoint_verified`` on the cursor is what was accepted.
    """
    body = cursor.get("checkpoint")
    if not isinstance(body, dict):
        return None
    raw_name = body.get("raw_path")
    name = raw_name if isinstance(raw_name, str) and raw_name else "checkpoint"
    if name != Path(name).name or name in {".", ".."}:
        return None
    path = slug_dir / name
    origin = as_text(body.get("origin"))
    size = as_int(body.get("tree_size"))
    root = decode_root(body.get("sha256_root_hash"))
    if origin is None or size is None or root is None or not path.is_file():
        return None
    for _attempt in range(5):
        try:
            parsed = to_sth(path.read_bytes(), origin, log_id)
        except (OSError, CtspyError, ValueError):
            time.sleep(0.05)
            continue
        if parsed.tree_size == size and parsed.root_hash == root and parsed.timestamp >= 0:
            return parsed.timestamp
        time.sleep(0.05)
    return None


def build_head(
    kind: str,
    cursor: dict[str, Any],
    slug_dir: Path,
    log_id: bytes,
    origin: str,
) -> dict[str, Any] | None:
    if not signature_accepted(kind, cursor):
        return None
    body = head_body(kind, cursor)
    if body is None:
        return None
    size = as_int(body.get("tree_size"))
    root = decode_root(body.get("sha256_root_hash"))
    if size is None or root is None:
        return None
    if kind == "entries":
        timestamp = as_int(body.get("timestamp"))
    else:
        timestamp = checkpoint_timestamp(slug_dir, cursor, log_id)
    if timestamp is None:
        return None
    started = as_text(cursor.get("started_utc"))
    receipt = preserve_receipt(origin, started_utc=started)
    # One head on the cursor, and no consistency proof against an earlier one:
    # heads.py's bootstrap. final_sth stays null; the log-list state is not a
    # verified Final STH. The receipt is the preserve tool's, and transport
    # stays unauthenticated (harvestio.preserve_receipt).
    return {
        "tree_size": size,
        "root_hash": root.hex(),
        "timestamp": timestamp,
        "bootstrap": True,
        "final_sth": None,
        "path_id": receipt.path_id,
        "vantage": receipt.vantage,
        "trust_class": receipt.trust_class,
    }


def stored_prefix(cursor: dict[str, Any]) -> tuple[int, str | None]:
    """Contiguous ``[0, n)`` the entry cursor stored, or ``(0, why not)``.

    ``preserve_beginnings`` advances ``next_index`` and ``entries_written``
    together from zero. They are a prefix only while they agree. A disagreement
    is not a hole we can draw, so nothing is held.
    """
    written = as_int(cursor.get("entries_written"))
    nxt = as_int(cursor.get("next_index"))
    if written is None or nxt is None:
        return 0, "cursor has no entries_written and next_index, so no prefix is held"
    if written != nxt:
        return (
            0,
            f"entries_written {written} and next_index {nxt} disagree, so no prefix is held",
        )
    return written, None


def budget_gaps(
    size: int,
    held_end: int,
    *,
    estimate: int | None,
    tiles: int | None,
    note: str | None,
) -> tuple[Gap, ...]:
    """Unstored indexes as ``budget`` gaps. Tile coverage is labelled estimate."""
    if size <= 0:
        return ()
    if note:
        detail = f"{note}; [0,{size}) is unread, not absent"
        return (Gap(0, size, GapState.BUDGET, detail, None),)
    if estimate is not None:
        covered = min(estimate, size)
        gaps: list[Gap] = []
        if covered > 0:
            tile_count = 0 if tiles is None else tiles
            detail = (
                f"estimate: {tile_count} tiles * {TILE_WIDTH} = {estimate} entries; "
                "not a verified inclusion, tiles were not re-proved into the signed root, "
                "and this span is not held"
            )
            if estimate > size:
                detail += f"; the estimate passes the head and is clipped to tree size {size}"
            gaps.append(Gap(0, covered, GapState.BUDGET, detail, None))
        if covered < size:
            detail = (
                "not stored: the monitor stopped under its capture budget; "
                f"[{covered},{size}) is unread, not absent"
            )
            gaps.append(Gap(covered, size, GapState.BUDGET, detail, None))
        return tuple(gaps)
    if held_end < size:
        detail = (
            "not stored: the monitor stopped under its capture budget at index "
            f"{held_end}; [{held_end},{size}) is unread, not absent"
        )
        return (Gap(held_end, size, GapState.BUDGET, detail, None),)
    return ()


def ranges_for(
    size: int,
    held_end: int,
    *,
    estimate: int | None,
    tiles: int | None,
    note: str | None,
) -> tuple[list[list[int]], list[dict[str, Any]]]:
    held_pairs = [] if held_end <= 0 else [(0, held_end)]
    unwalked = _partition(
        size,
        held_pairs,
        budget_gaps(size, held_end, estimate=estimate, tiles=tiles, note=note),
        _UNFETCHED,
    )
    return [list(span) for span in held_pairs], unwalked


def row_for(slug_dir: Path) -> tuple[dict[str, Any], Summary]:
    payload = read_json(slug_dir / "cursor.json")
    if not isinstance(payload, dict):
        raise ValueError(f"{slug_dir.name}: cursor is not a JSON object")
    cursor: dict[str, Any] = payload
    kind = kind_of(cursor)
    if kind is None:
        raise ValueError(
            f"{slug_dir.name}: schema {cursor.get('schema')!r} is not a preserve cursor"
        )
    origin = origin_of(kind, cursor)
    if origin is None:
        raise ValueError(f"{slug_dir.name}: origin is missing")
    try:
        log_id = parse_log_id(cursor.get("log_id"))
    except HarvestFormatError as exc:
        raise ValueError(f"{slug_dir.name}: {exc}") from exc

    head = build_head(kind, cursor, slug_dir, log_id, origin)
    cursor_size = as_int((head_body(kind, cursor) or {}).get("tree_size"))
    if cursor_size is not None and head is None:
        print(
            f"{slug_dir.name}: cursor tree_size {cursor_size} is not an accepted head "
            "(signature unverified, or the checkpoint timestamp does not match); "
            "no range is stated",
            file=sys.stderr,
        )

    estimate: int | None = None
    tiles: int | None = None
    note: str | None = None
    held_end = 0
    if kind == "tiles":
        tiles = as_int(cursor.get("tiles_written")) or 0
        estimate = tiles * TILE_WIDTH
        covered: int | None = estimate
        is_estimate = True
    else:
        stored, note = stored_prefix(cursor)
        covered = stored
        is_estimate = False
        if head is not None and note is None:
            held_end = min(stored, head["tree_size"])

    if head is None:
        held: list[list[int]] = []
        unwalked: list[dict[str, Any]] = []
    else:
        held, unwalked = ranges_for(
            head["tree_size"],
            held_end,
            estimate=estimate if kind == "tiles" else None,
            tiles=tiles,
            note=note,
        )

    row = {
        "log_id": log_id.hex(),
        "origin": origin,
        "head": head,
        "held": held,
        "unwalked": unwalked,
        "held_root_hash": None,
        "conflicted": False,
        "complete": False,
        "may_claim_absent": False,
        "absence_basis": {"independent_path_classes": 0},
        "state": _state(head, held, False),
    }
    tree_size = head["tree_size"] if head is not None else cursor_size
    return row, Summary(slug_dir.name, covered, is_estimate, tree_size)


def collect(entries: Path) -> tuple[list[dict[str, Any]], list[Summary]]:
    rows: list[dict[str, Any]] = []
    summaries: list[Summary] = []
    slugs = sorted(
        (path for path in entries.iterdir() if path.is_dir() and (path / "cursor.json").is_file()),
        key=lambda path: path.name,
    )
    for slug_dir in slugs:
        row, summary = row_for(slug_dir)
        rows.append(row)
        summaries.append(summary)
    rows.sort(key=lambda row: (row["log_id"], row["origin"]))
    return rows, summaries


def document_of(rows: list[dict[str, Any]]) -> dict[str, Any]:
    return {"schema": SCHEMA, "limits": list(LIMITS), "logs": rows}


def format_covered(summary: Summary) -> str:
    if summary.covered is None:
        return "-"
    text = f"{summary.covered:,}"
    if summary.estimate:
        return f"{text} est"
    return text


def format_size(size: int | None) -> str:
    if size is None:
        return "-"
    return f"{size:,}"


def format_fraction(summary: Summary) -> str:
    if summary.covered is None or summary.tree_size is None or summary.tree_size <= 0:
        return "-"
    return f"{summary.covered / summary.tree_size:.8f}"


def format_table(summaries: list[Summary]) -> str:
    header = ["slug", "covered", "tree_size", "fraction"]
    body = [
        [
            summary.slug,
            format_covered(summary),
            format_size(summary.tree_size),
            format_fraction(summary),
        ]
        for summary in summaries
    ]
    rows = [header, *body]
    widths = [max(len(row[index]) for row in rows) for index in range(len(header))]

    def line(row: list[str]) -> str:
        cells = [
            row[index].ljust(widths[index]) if index == 0 else row[index].rjust(widths[index])
            for index in range(len(header))
        ]
        return "  ".join(cells).rstrip()

    return "\n".join(line(row) for row in rows)


def write_document(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".json.tmp")
    tmp.write_bytes(render(doc))
    tmp.replace(path)


def main() -> int:
    root = data_root()
    entries = root / "entries"
    if not entries.is_dir():
        print(f"no entries directory at {entries}", file=sys.stderr)
        return 1
    try:
        rows, summaries = collect(entries)
    except (OSError, json.JSONDecodeError, UnicodeError, ValueError) as exc:
        print(exc, file=sys.stderr)
        return 1
    doc = document_of(rows)
    problems = validate(doc)
    if problems:
        print(f"coverage.validate refused the document ({len(problems)}):", file=sys.stderr)
        for problem in problems:
            print(f"  {problem}", file=sys.stderr)
        return 1
    out = root / "coverage" / OUTPUT_NAME
    write_document(out, doc)
    print(f"wrote {out}")
    print(format_table(summaries))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
