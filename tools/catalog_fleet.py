"""Build a ``certledger.ca-catalog/1`` for every RFC 6962 preserve slug.

An RFC 6962 slug here is an ``entries/<slug>/`` directory that has ``shard-*.cle1``
and a ``certledger.preserve-cursor/1`` cursor. Tile cursors are a different store
and are left unread. Each kept slug is accumulated with ``certledger.catalog``
from the first ``--limit`` complete CLE1 records (``certledger.harvestio``, the
same reader a preserve job's appending shard is safe to open). A torn tail raises
``HarvestFormatError``; that shard stops and the complete records already yielded
are what the document is built from. No socket is opened and no preserve process
is stopped.

The file lands at ``CERTLEDGER_DATA/artifacts/ca-catalog-1-<slug>-limit<limit>.json``.
A file whose mtime is less than two hours old is left in place unless ``--force``.
Each document, written or skipped, is passed through ``catalog.validate``.

  python tools/catalog_fleet.py
  python tools/catalog_fleet.py --force
  python tools/catalog_fleet.py --slug digicert-sphinx2026h1 --limit 5000
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "asn1core"))
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent / "pkix"))
sys.path.insert(0, str(ROOT.parent / "sigwire"))
sys.path.insert(0, str(ROOT.parent / "idnawire"))
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tools"))

from build_ca_catalog import atomic_write, utc_now  # noqa: E402

from certledger import __version__  # noqa: E402
from certledger.catalog import Catalog, counts, document, render, validate  # noqa: E402
from certledger.datapath import DataPathUnset, data_root  # noqa: E402
from certledger.harvestio import (  # noqa: E402
    CURSOR_SCHEMA,
    HarvestFormatError,
    iter_cle1_file,
    load_cursor,
    parse_log_id,
)

# Same name rule as harvestio._shard_paths: shard-000000.cle1 before shard-000001.cle1.
_SHARD_NAME = re.compile(r"shard-(\d+)\.cle1\Z")
_FRESH_S = 2 * 60 * 60
_DEFAULT_LIMIT = 5000


def shard_paths(slug_dir: Path) -> list[Path]:
    """``shard-*.cle1`` in ``slug_dir`` only, in harvest order."""
    paths = [path for path in slug_dir.glob("shard-*.cle1") if path.is_file()]

    def key(path: Path) -> tuple[int, str]:
        match = _SHARD_NAME.fullmatch(path.name)
        if match is None:
            return (10**18, path.name)
        return (int(match.group(1)), path.name)

    paths.sort(key=key)
    return paths


def read_json_retry(path: Path) -> object:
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


def origin_of(cursor: dict) -> str:
    origin = cursor.get("origin")
    if not isinstance(origin, str) or origin.strip() == "":
        origin = cursor.get("url")
    if not isinstance(origin, str) or origin.strip() == "":
        raise ValueError("cursor has no origin url")
    return origin.strip()


def output_path(slug: str, limit: int) -> Path:
    return data_root() / "artifacts" / f"ca-catalog-1-{slug}-limit{limit}.json"


def is_fresh(path: Path, *, now: float) -> bool:
    """True when ``path`` exists and its mtime is less than two hours before ``now``."""
    if not path.is_file():
        return False
    return (now - path.stat().st_mtime) < _FRESH_S


def preserve_dirs(entries: Path) -> tuple[list[Path], list[tuple[str, str]]]:
    """RFC 6962 slug directories, plus slugs whose cursor could not be read.

    A directory without ``shard-*.cle1``, without ``cursor.json``, or whose cursor
    schema is not :data:`CURSOR_SCHEMA` (tile captures included) is not a row.
    """
    kept: list[Path] = []
    broken: list[tuple[str, str]] = []
    if not entries.is_dir():
        return kept, broken
    for child in sorted(
        (path for path in entries.iterdir() if path.is_dir()), key=lambda p: p.name
    ):
        if not shard_paths(child):
            continue
        cursor_path = child / "cursor.json"
        if not cursor_path.is_file():
            continue
        try:
            payload = read_json_retry(cursor_path)
        except (OSError, json.JSONDecodeError, UnicodeError) as exc:
            broken.append((child.name, f"{type(exc).__name__}: {exc}"))
            continue
        if not isinstance(payload, dict):
            broken.append((child.name, "cursor is not an object"))
            continue
        if payload.get("schema") != CURSOR_SCHEMA:
            continue
        kept.append(child)
    return kept, broken


def accumulate(slug: str, slug_dir: Path, limit: int) -> tuple[Catalog, str | None]:
    """Observe up to ``limit`` complete records. A torn shard stops that shard."""
    cursor = load_cursor(slug_dir)
    log_id = parse_log_id(cursor.get("log_id"))
    catalog = Catalog()
    catalog.note_log(log_id, origin_of(cursor))
    catalog.note(
        f"built from the first {limit} stored entries of {slug}; not a complete walk of the log"
    )
    remaining = limit
    torn: str | None = None
    for shard in shard_paths(slug_dir):
        if remaining <= 0:
            break
        try:
            for index, leaf, extra in iter_cle1_file(shard):
                catalog.observe(log_id, index, leaf, extra)
                remaining -= 1
                read = limit - remaining
                if read % 500 == 0:
                    print(f"{slug}: read {read}", file=sys.stderr, flush=True)
                if remaining <= 0:
                    break
        except HarvestFormatError as exc:
            print(f"{slug}: {exc}", file=sys.stderr, flush=True)
            catalog.note(
                f"stopped {shard.name} at a torn tail; complete CLE1 records before it were kept"
            )
            torn = shard.name
            break
    return catalog, torn


def summary_line(
    slug: str,
    *,
    cas: int | None,
    signed_edges: int | None,
    chain_asserted_edges: int | None,
    problems: int | None,
    status: str,
    detail: str = "",
) -> str:
    def cell(value: int | None) -> str:
        return "-" if value is None else str(value)

    line = (
        f"{slug}  cas={cell(cas)}  signed_edges={cell(signed_edges)}  "
        f"chain_asserted_edges={cell(chain_asserted_edges)}  problems={cell(problems)}  {status}"
    )
    if detail:
        line += f"  {detail}"
    return line


def line_for_document(slug: str, doc: dict, *, status: str, detail: str = "") -> tuple[str, int]:
    summary = counts(doc)
    problems = validate(doc)
    for problem in problems:
        print(f"{slug}: {problem}", file=sys.stderr, flush=True)
    line = summary_line(
        slug,
        cas=summary["cas"],
        signed_edges=summary["signed_edges"],
        chain_asserted_edges=summary["chain_asserted_edges"],
        problems=len(problems),
        status=status,
        detail=detail,
    )
    return line, len(problems)


def build_slug(slug: str, slug_dir: Path, limit: int) -> tuple[dict, str]:
    catalog, torn = accumulate(slug, slug_dir, limit)
    command = f"python tools/catalog_fleet.py --slug {slug} --limit {limit}"
    doc = document(catalog, written_utc=utc_now(), command=command, version=__version__)
    detail = f"stopped {torn}" if torn else ""
    return doc, detail


def run(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--limit",
        type=int,
        default=_DEFAULT_LIMIT,
        help="complete CLE1 records to read from each slug (default: 5000)",
    )
    parser.add_argument(
        "--force",
        action="store_true",
        help="rewrite a catalog even when the output file is less than two hours old",
    )
    parser.add_argument(
        "--slug",
        action="append",
        default=None,
        help="only this slug (repeatable). Default: every RFC 6962 preserve slug",
    )
    args = parser.parse_args(argv)
    if args.limit < 1:
        print("--limit must be a positive integer", file=sys.stderr)
        return 2
    try:
        root = data_root()
    except DataPathUnset as exc:
        print(str(exc), file=sys.stderr)
        return 1

    entries = root / "entries"
    slugs, broken = preserve_dirs(entries)
    by_name = {path.name: path for path in slugs}
    if args.slug:
        missing = [
            name
            for name in dict.fromkeys(args.slug)
            if name not in by_name and name not in {slug for slug, _message in broken}
        ]
        for name in missing:
            broken.append((name, "not an RFC 6962 preserve slug with CLE1 shards"))
        wanted = set(args.slug)
        slugs = [path for path in slugs if path.name in wanted]
        broken = [(slug, message) for slug, message in broken if slug in wanted]

    print(
        f"CERTLEDGER_DATA={root}  slugs={len(slugs)}  limit={args.limit}",
        file=sys.stderr,
        flush=True,
    )
    failures = 0
    printed = 0
    now = time.time()
    rows: list[tuple[str, Path | None, str | None]] = [
        (slug, None, message) for slug, message in broken
    ]
    rows.extend((path.name, path, None) for path in slugs)
    for slug, slug_dir, message in sorted(rows, key=lambda item: item[0]):
        printed += 1
        if slug_dir is None:
            failures += 1
            print(
                summary_line(
                    slug,
                    cas=None,
                    signed_edges=None,
                    chain_asserted_edges=None,
                    problems=None,
                    status="error",
                    detail=message or "unreadable cursor",
                ),
                flush=True,
            )
            continue
        dest = output_path(slug, args.limit)
        try:
            if not args.force and is_fresh(dest, now=now):
                payload = read_json_retry(dest)
                if not isinstance(payload, dict):
                    raise ValueError(f"{dest}: catalog is not an object")
                line, problems = line_for_document(slug, payload, status="skipped")
                print(line, flush=True)
                if problems:
                    failures += 1
                continue
            print(f"{slug}: reading {args.limit}", file=sys.stderr, flush=True)
            doc, detail = build_slug(slug, slug_dir, args.limit)
            problems = validate(doc)
            for problem in problems:
                print(f"{slug}: {problem}", file=sys.stderr, flush=True)
            if problems:
                failures += 1
                status = "not-written"
            else:
                atomic_write(dest, render(doc).encode("utf-8"))
                print(f"wrote {dest}", file=sys.stderr, flush=True)
                status = "wrote"
            summary = counts(doc)
            print(
                summary_line(
                    slug,
                    cas=summary["cas"],
                    signed_edges=summary["signed_edges"],
                    chain_asserted_edges=summary["chain_asserted_edges"],
                    problems=len(problems),
                    status=status,
                    detail=detail,
                ),
                flush=True,
            )
        except (OSError, ValueError, HarvestFormatError) as exc:
            failures += 1
            print(
                summary_line(
                    slug,
                    cas=None,
                    signed_edges=None,
                    chain_asserted_edges=None,
                    problems=None,
                    status="error",
                    detail=str(exc),
                ),
                flush=True,
            )
    if printed == 0:
        print("no RFC 6962 preserve slugs with CLE1 shards")
    return 1 if failures else 0


def main(argv: list[str] | None = None) -> int:
    return run(argv)


if __name__ == "__main__":
    raise SystemExit(main())
