"""Census leaf keys for every RFC 6962 preserve slug.

Discovers ``CERTLEDGER_DATA/entries/<slug>/`` whose ``cursor.json`` schema is
``certledger.preserve-cursor/1`` (the CLE1 capture from ``tools/preserve_beginnings.py``,
RFC 6962 ``get-entries``). Static-CT tile captures are a different schema and are skipped.

Each slug is handed to :func:`certledger.leafcensus.run_census` with that module's ``limit``
(new leaves this run, not a rewrite of the cursor). Output stays in
``CERTLEDGER_DATA/leaf-shards/<slug>/``, which is where ``tools/leaf_census.py`` writes.
The census itself is resume-safe and stops on a torn shard tail; this tool does not fetch
and does not lock shard files, so it can run while a preserve job is appending.

  python tools/census_fleet.py
  python tools/census_fleet.py --limit 20000
  python tools/census_fleet.py digicert-sphinx2026h1 --limit 20000
"""

from __future__ import annotations

import argparse
import json
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "asn1core"))
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent / "pkix"))
sys.path.insert(0, str(ROOT.parent / "idnawire"))
sys.path.insert(0, str(ROOT.parent / "sigwire"))
sys.path.insert(0, str(ROOT))

from certledger.datapath import data_root  # noqa: E402
from certledger.harvestio import CURSOR_SCHEMA  # noqa: E402
from certledger.leafcensus import TILE_CURSOR_SCHEMA, run_census  # noqa: E402

DEFAULT_LIMIT = 20_000
_HISTOGRAM_KEYS = (
    "leaves_by_curve_name",
    "distinct_by_curve_name",
    "leaves_by_rsa_modulus_bits",
    "distinct_by_rsa_modulus_bits",
    "leaves_by_family",
    "distinct_by_family",
)


def read_json(path: Path) -> object:
    """Read JSON, retrying a torn replace from a preserve process."""
    last: OSError | json.JSONDecodeError | UnicodeError | None = None
    for attempt in range(1, 4):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError, UnicodeError) as exc:
            last = exc
            if attempt < 3:
                time.sleep(0.05)
    if last is None:
        raise OSError(f"could not read {path}")
    raise last


def classify_slug(entry_dir: Path) -> tuple[str, str | None]:
    """Return ``(kind, error)``. ``rfc6962`` is a preserve-cursor CLE1 capture."""
    cursor = entry_dir / "cursor.json"
    if not cursor.is_file():
        return "no-cursor", None
    try:
        payload = read_json(cursor)
    except (OSError, json.JSONDecodeError, UnicodeError) as exc:
        return "unreadable", f"{type(exc).__name__}: {exc}"
    if not isinstance(payload, dict):
        return "unreadable", "cursor is not a JSON object"
    schema = payload.get("schema")
    if schema == CURSOR_SCHEMA:
        return "rfc6962", None
    if schema == TILE_CURSOR_SCHEMA:
        return "tiles", None
    return "other", None if schema is None else str(schema)


def rfc6962_slugs(entries: Path) -> tuple[list[str], list[str]]:
    """Sorted RFC 6962 slugs, and one-line notes for directories that are not."""
    slugs: list[str] = []
    notes: list[str] = []
    if not entries.is_dir():
        return slugs, [f"no entries directory at {entries}"]
    for entry_dir in sorted(path for path in entries.iterdir() if path.is_dir()):
        kind, detail = classify_slug(entry_dir)
        if kind == "rfc6962":
            slugs.append(entry_dir.name)
        elif kind == "tiles":
            notes.append(f"skip {entry_dir.name}: static-CT tile cursor, not RFC 6962")
        elif kind == "unreadable":
            notes.append(f"skip {entry_dir.name}: cursor unreadable ({detail})")
        elif kind == "other":
            notes.append(f"skip {entry_dir.name}: schema {detail}, not RFC 6962")
    return slugs, notes


def _unique(names: list[str]) -> list[str]:
    seen: set[str] = set()
    out: list[str] = []
    for name in names:
        if name in seen:
            continue
        seen.add(name)
        out.append(name)
    return out


def histogram(document: dict[str, Any]) -> dict[str, Any]:
    """Leaves, distinct keys, and the curve and RSA class counts from ``key-census.json``."""
    summary: dict[str, Any] = {
        "leaves": document.get("entries_read"),
        "distinct_keys": document.get("distinct_keys"),
        "this_run": document.get("entries_this_run"),
        "unreadable": document.get("unreadable"),
    }
    for key in _HISTOGRAM_KEYS:
        summary[key] = _count_map(document.get(key))
    return summary


def _count_map(value: object) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    rows = [(str(name), count) for name, count in value.items() if isinstance(count, int)]
    rows.sort(key=lambda item: (-item[1], item[0]))
    return dict(rows)


def _top_class(counts: dict[str, int]) -> str:
    if not counts:
        return "(none)"
    name, count = next(iter(counts.items()))
    return f"{name}={count}"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "slugs",
        nargs="*",
        help="RFC 6962 entry-directory slug; default is every preserve-cursor slug",
    )
    parser.add_argument("--slug", action="append", default=[], help="slug, repeatable")
    parser.add_argument(
        "--limit",
        type=int,
        default=DEFAULT_LIMIT,
        help=(
            f"max new leaves to read per slug this run (leafcensus limit; default {DEFAULT_LIMIT})"
        ),
    )
    parser.add_argument(
        "--fresh",
        action="store_true",
        help="ignore the census cursor and read from the first stored leaf again",
    )
    parser.add_argument(
        "--no-pem",
        action="store_true",
        help="do not write the unscreenable SPKI PEM or its meta sidecar",
    )
    parser.add_argument(
        "--checkpoint",
        type=int,
        default=2000,
        help="commit the census every this many new leaves (default 2000)",
    )
    args = parser.parse_args(argv)
    if args.limit < 0:
        raise SystemExit("--limit must be >= 0")
    if args.checkpoint < 0:
        raise SystemExit("--checkpoint must be >= 0")

    root = data_root(ensure=True)
    entries = root / "entries"
    discovered, notes = rfc6962_slugs(entries)
    requested = _unique([*args.slugs, *args.slug])
    code = 0
    if requested:
        known = set(discovered)
        slugs = []
        for slug in requested:
            if slug in known:
                slugs.append(slug)
                continue
            kind, detail = classify_slug(entries / slug)
            extra = f": {detail}" if detail else ""
            print(f"{slug}: not an RFC 6962 preserve slug ({kind}{extra})", flush=True)
            code = 1
    else:
        slugs = discovered

    print(f"CERTLEDGER_DATA={root}", flush=True)
    print(
        f"rfc6962 slugs={len(discovered)} running={len(slugs)} limit={args.limit}",
        flush=True,
    )
    for note in notes:
        print(note, flush=True)
    if not slugs:
        print("no RFC 6962 preserve slugs to census", flush=True)
        return 1

    command = "python tools/census_fleet.py " + " ".join(sys.argv[1:] if argv is None else argv)
    summaries: dict[str, Any] = {}
    for slug in slugs:
        entry_dir = entries / slug
        out_dir = root / "leaf-shards" / slug
        print(f"{slug}: census limit={args.limit} -> {out_dir}", flush=True)

        def progress(n: int, *, slug: str = slug) -> None:
            print(f"{slug}: {n} new leaves", flush=True)

        try:
            result = run_census(
                entry_dir,
                out_dir,
                limit=args.limit,
                command=command,
                write_pem=not args.no_pem,
                fresh=args.fresh,
                checkpoint_every=args.checkpoint,
                on_progress=progress,
            )
        except (OSError, ValueError, RuntimeError, json.JSONDecodeError) as exc:
            print(f"{slug}: FAILED {type(exc).__name__}: {exc}", flush=True)
            code = 1
            continue
        print(result.report, flush=True)
        print(flush=True)
        summaries[slug] = histogram(result.document)
        code = max(code, result.exit_code)

    print("histograms", flush=True)
    print(json.dumps(summaries, indent=2), flush=True)
    for slug, row in summaries.items():
        curves = row["leaves_by_curve_name"]
        rsa = row["leaves_by_rsa_modulus_bits"]
        print(
            f"{slug}: leaves={row['leaves']} distinct_keys={row['distinct_keys']} "
            f"top_curve={_top_class(curves)} top_rsa={_top_class(rsa)}",
            flush=True,
        )
    return code


if __name__ == "__main__":
    raise SystemExit(main())
