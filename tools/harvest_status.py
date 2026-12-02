"""Print preserve-job status from CERTLEDGER_DATA/entries/*/cursor.json.

Read-only. Opens cursor files only: shard and tile files stay untouched, nothing
is written, and the network is not used. Safe while preserve_beginnings.py or
preserve_tiles.py is downloading.

  python tools/harvest_status.py
  python tools/harvest_status.py --json
  python tools/harvest_status.py --watch 15

state is the log-list state stored on the cursor. tree% is stored leaves
over the signed tree size (tile jobs use entries_estimate). GiB is
bytes_written from the cursor, not a directory walk. The summary counts a
job complete only when its resume index has reached that tree size.
"""

from __future__ import annotations

import argparse
import datetime
import json
import sys
import time
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from certledger.datapath import DataPathUnset, data_root  # noqa: E402

# Full data tiles are 256 leaves wide (ctspy.tiles.FULL_WIDTH, c2sp tlog-tiles).
# Local on purpose: status must not import the tile parser or open tile files.
TILE_LEAVES = 256
GIB = 1024**3

_SCHEMAS = {
    "certledger.preserve-cursor/1": "entries",
    "certledger.preserve-tiles-cursor/1": "tiles",
}


@dataclass(frozen=True, slots=True)
class Job:
    slug: str
    kind: str
    progress: int | None
    unit: str | None
    tree_size: int | None
    fraction: float | None
    bytes_written: int
    updated_utc: str | None
    state: str | None
    verified: bool | None
    phase: str
    schema: str | None = None
    description: str | None = None
    entries_estimate: int | None = None
    resume_at: int | None = None
    error: str | None = None


@dataclass(frozen=True, slots=True)
class Totals:
    logs: int
    bytes_written: int
    entries: int
    tiles: int
    tile_leaves: int
    in_flight: int
    complete: int
    unreadable: int


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def as_int(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def as_bool(value: object) -> bool | None:
    if isinstance(value, bool):
        return value
    return None


def as_text(value: object) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def mapping_int(value: object, key: str) -> int | None:
    if not isinstance(value, dict):
        return None
    return as_int(value.get(key))


def read_json(path: Path) -> object:
    """Read a cursor, retrying a torn replace from the writer."""
    last: OSError | json.JSONDecodeError | UnicodeError | None = None
    for attempt in range(1, 4):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeError) as exc:
            last = exc
            if attempt < 3:
                time.sleep(0.05)
    if last is None:
        raise OSError(f"could not read {path.name}")
    raise last


def tile_span(tree_size: int) -> int:
    full, partial = divmod(tree_size, TILE_LEAVES)
    return full + (1 if partial else 0)


def kind_of(cursor: dict) -> str:
    schema = as_text(cursor.get("schema"))
    named = _SCHEMAS.get(schema or "")
    if named:
        return named
    if "tiles_written" in cursor or "next_tile" in cursor:
        return "tiles"
    if "entries_written" in cursor or "next_index" in cursor:
        return "entries"
    return "unknown"


def tree_size_of(kind: str, cursor: dict) -> int | None:
    if kind == "tiles":
        size = mapping_int(cursor.get("checkpoint"), "tree_size")
        if size is not None:
            return size
    size = mapping_int(cursor.get("head"), "tree_size")
    if size is not None:
        return size
    return mapping_int(cursor.get("checkpoint"), "tree_size")


def verified_flag(kind: str, cursor: dict) -> bool | None:
    if kind == "entries":
        head = cursor.get("head")
        if isinstance(head, dict):
            return as_bool(head.get("signature_verified"))
        return None
    if kind == "tiles":
        flag = as_bool(cursor.get("checkpoint_verified"))
        if flag is not None:
            return flag
        checkpoint = cursor.get("checkpoint")
        if isinstance(checkpoint, dict):
            return as_bool(checkpoint.get("checkpoint_verified"))
    return None


def resume_at(kind: str, cursor: dict) -> int | None:
    if kind == "entries":
        return as_int(cursor.get("next_index"))
    if kind == "tiles":
        return as_int(cursor.get("next_tile"))
    return None


def reached_end(kind: str, cursor: dict, tree_size: int | None) -> bool:
    if tree_size is None:
        return False
    if kind == "entries":
        resume = as_int(cursor.get("next_index"))
        if resume is None:
            resume = as_int(cursor.get("entries_written")) or 0
        return resume >= tree_size
    if kind == "tiles":
        resume = as_int(cursor.get("next_tile"))
        if resume is None:
            resume = as_int(cursor.get("tiles_written")) or 0
        return resume >= tile_span(tree_size)
    return False


def leaf_fraction(
    kind: str, progress: int | None, tree_size: int | None, cursor: dict
) -> float | None:
    if tree_size is None:
        return None
    if tree_size <= 0:
        return 1.0
    if kind == "entries":
        return (progress or 0) / tree_size
    if kind != "tiles":
        return None
    estimate = as_int(cursor.get("entries_estimate"))
    # A zero estimate with tiles already stored means the tile did not parse;
    # count full-width tiles so the row does not claim an empty tree.
    if estimate is None or (estimate == 0 and progress):
        leaves = (progress or 0) * TILE_LEAVES
    else:
        leaves = estimate
    return leaves / tree_size


def unreadable(slug: str, message: str) -> Job:
    return Job(
        slug=slug,
        kind="unreadable",
        progress=None,
        unit=None,
        tree_size=None,
        fraction=None,
        bytes_written=0,
        updated_utc=None,
        state=None,
        verified=None,
        phase="unknown",
        error=message,
    )


def job_from_cursor(slug: str, cursor: dict) -> Job:
    kind = kind_of(cursor)
    if kind == "entries":
        progress = as_int(cursor.get("entries_written"))
        unit = "entries"
    elif kind == "tiles":
        progress = as_int(cursor.get("tiles_written"))
        unit = "tiles"
    else:
        progress = None
        unit = None
    tree_size = tree_size_of(kind, cursor)
    raw_bytes = as_int(cursor.get("bytes_written"))
    return Job(
        slug=slug,
        kind=kind,
        progress=progress,
        unit=unit,
        tree_size=tree_size,
        fraction=leaf_fraction(kind, progress, tree_size, cursor),
        bytes_written=raw_bytes if raw_bytes is not None and raw_bytes >= 0 else 0,
        updated_utc=as_text(cursor.get("updated_utc")),
        state=as_text(cursor.get("state")),
        verified=verified_flag(kind, cursor),
        phase="complete" if reached_end(kind, cursor, tree_size) else "in-flight",
        schema=as_text(cursor.get("schema")),
        description=as_text(cursor.get("description")),
        entries_estimate=as_int(cursor.get("entries_estimate")) if kind == "tiles" else None,
        resume_at=resume_at(kind, cursor),
    )


def load_job(slug: str, path: Path) -> Job:
    try:
        payload = read_json(path)
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        detail = f"{type(exc).__name__}: {exc}"
        if len(detail) > 180:
            detail = detail[:177] + "..."
        return unreadable(slug, detail)
    if not isinstance(payload, dict):
        return unreadable(slug, "cursor is not a JSON object")
    return job_from_cursor(slug, payload)


def collect(entries: Path) -> tuple[list[Job], list[str]]:
    jobs: list[Job] = []
    waiting: list[str] = []
    for child in sorted(entries.iterdir(), key=lambda path: path.name):
        if not child.is_dir():
            continue
        cursor = child / "cursor.json"
        if not cursor.is_file():
            waiting.append(child.name)
            continue
        jobs.append(load_job(child.name, cursor))
    return jobs, waiting


def totals_of(jobs: list[Job]) -> Totals:
    readable = [job for job in jobs if job.error is None]
    return Totals(
        logs=len(readable),
        bytes_written=sum(job.bytes_written for job in readable),
        entries=sum(job.progress or 0 for job in readable if job.kind == "entries"),
        tiles=sum(job.progress or 0 for job in readable if job.kind == "tiles"),
        tile_leaves=sum(job.entries_estimate or 0 for job in readable if job.kind == "tiles"),
        in_flight=sum(1 for job in readable if job.phase == "in-flight"),
        complete=sum(1 for job in readable if job.phase == "complete"),
        unreadable=sum(1 for job in jobs if job.error is not None),
    )


def format_percent(fraction: float | None) -> str:
    if fraction is None:
        return "-"
    pct = fraction * 100
    if pct >= 10:
        return f"{pct:.2f}%"
    return f"{pct:.4f}%"


def format_progress(job: Job) -> str:
    if job.progress is None:
        return "-"
    return f"{job.progress:,}"


def format_verified(flag: bool | None) -> str:
    if flag is None:
        return "-"
    return "yes" if flag else "no"


def render_table(jobs: list[Job]) -> str:
    header = ["slug", "kind", "progress", "tree%", "GiB", "updated_utc", "state", "verified"]
    rows = [
        [
            job.slug,
            job.kind,
            format_progress(job),
            format_percent(job.fraction),
            f"{job.bytes_written / GIB:.3f}",
            job.updated_utc or "-",
            job.state or "-",
            format_verified(job.verified),
        ]
        for job in jobs
    ]
    body = [header, *rows]
    widths = [max(len(row[index]) for row in body) for index in range(len(header))]
    right = {2, 3, 4}

    def line(row: list[str]) -> str:
        cells = [
            text.rjust(widths[index]) if index in right else text.ljust(widths[index])
            for index, text in enumerate(row)
        ]
        return "  ".join(cells).rstrip()

    return "\n".join(line(row) for row in body)


def summary_line(totals: Totals) -> str:
    parts = [
        f"{totals.logs} logs",
        f"{totals.bytes_written / GIB:.3f} GiB",
        f"{totals.entries:,} entries",
        f"{totals.tiles:,} tiles",
    ]
    if totals.tile_leaves:
        parts.append(f"~{totals.tile_leaves:,} tile leaves")
    parts.append(f"{totals.in_flight} in flight")
    parts.append(f"{totals.complete} complete")
    if totals.unreadable:
        parts.append(f"{totals.unreadable} unreadable")
    return "  ".join(parts)


def render_text(root: Path, jobs: list[Job], waiting: list[str], *, now: str) -> str:
    lines = [f"CERTLEDGER_DATA={root}  {now}  (bytes_written from cursor.json)"]
    if jobs:
        lines.append(render_table(jobs))
        lines.append("")
        lines.append(summary_line(totals_of(jobs)))
        for job in jobs:
            if job.error:
                lines.append(f"  {job.slug}: {job.error}")
    elif not waiting:
        lines.append("no preserve jobs under entries/")
    if waiting:
        lines.append("awaiting cursor: " + ", ".join(waiting))
    return "\n".join(lines)


def job_dict(job: Job) -> dict[str, object]:
    fraction = None if job.fraction is None else round(job.fraction, 8)
    return {
        "slug": job.slug,
        "kind": job.kind,
        "schema": job.schema,
        "description": job.description,
        "progress": job.progress,
        "unit": job.unit,
        "tree_size": job.tree_size,
        "fraction_of_tree": fraction,
        "bytes_written": job.bytes_written,
        "gib": round(job.bytes_written / GIB, 6),
        "updated_utc": job.updated_utc,
        "state": job.state,
        "verified": job.verified,
        "phase": job.phase,
        "entries_estimate": job.entries_estimate,
        "resume_at": job.resume_at,
        "error": job.error,
    }


def json_payload(root: Path, jobs: list[Job], waiting: list[str], *, now: str) -> dict[str, object]:
    totals = totals_of(jobs)
    return {
        "awaiting_cursor": waiting,
        "data_root": str(root),
        "generated_utc": now,
        "jobs": [job_dict(job) for job in jobs],
        "totals": {
            "bytes_written": totals.bytes_written,
            "complete": totals.complete,
            "entries": totals.entries,
            "gib": round(totals.bytes_written / GIB, 6),
            "in_flight": totals.in_flight,
            "logs": totals.logs,
            "tile_leaves_estimate": totals.tile_leaves,
            "tiles": totals.tiles,
            "unreadable": totals.unreadable,
        },
    }


def publish(root: Path, *, json_mode: bool, clear: bool) -> int:
    entries = root / "entries"
    if not entries.is_dir():
        print(f"no entries directory at {entries}", file=sys.stderr)
        return 1
    try:
        jobs, waiting = collect(entries)
    except OSError as exc:
        print(f"cannot read {entries}: {exc}", file=sys.stderr)
        return 1
    now = utc_now()
    if json_mode:
        text = json.dumps(json_payload(root, jobs, waiting, now=now), indent=2, sort_keys=True)
    else:
        text = render_text(root, jobs, waiting, now=now)
    if clear:
        sys.stdout.write("\033[2J\033[H")
    sys.stdout.write(text)
    sys.stdout.write("\n")
    sys.stdout.flush()
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="write one JSON object to stdout instead of the table",
    )
    parser.add_argument(
        "--watch",
        type=float,
        metavar="SECONDS",
        help="reprint every SECONDS until interrupted (stdlib sleep only)",
    )
    args = parser.parse_args(argv)
    if args.watch is not None and args.watch <= 0:
        print("--watch SECONDS must be > 0", file=sys.stderr)
        return 2
    try:
        root = data_root()
    except DataPathUnset as exc:
        print(str(exc), file=sys.stderr)
        return 1
    try:
        if args.watch is None:
            return publish(root, json_mode=args.json, clear=False)
        while True:
            code = publish(
                root,
                json_mode=args.json,
                clear=sys.stdout.isatty() and not args.json,
            )
            if code != 0:
                return code
            time.sleep(args.watch)
    except KeyboardInterrupt:
        return 0
    except BrokenPipeError:
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
