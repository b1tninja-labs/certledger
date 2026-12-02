"""Counts over a stored harvest prefix. This tool does not fetch.

``--slug`` names preserve directories. With no ``--slug``, every subdirectory of
``--entries`` is counted (default: ``data_root() / "entries"``). ``--out`` defaults
to ``data_root() / "query" / "aggregates.json"``. ``--limit`` caps leaves per
directory.

The TLD is the last DNS label, not a public-suffix boundary. Each figure is the
stored prefix and carries the preserve cursors. The file is what
``tools/query_serve.py`` serves at ``GET /aggregates``.

  python tools/query_rollup.py --slug path/to/entries/some-log --out path/to/aggregates.json
  python tools/query_rollup.py --limit 1000
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "asn1core"))
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent / "pkix"))
sys.path.insert(0, str(ROOT.parent / "idnawire"))
sys.path.insert(0, str(ROOT.parent / "sigwire"))
sys.path.insert(0, str(ROOT))

from certledger.datapath import data_root  # noqa: E402
from certledger.queryrollup import rollup, write_rollup  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Count a stored harvest prefix. Does not fetch.")
    parser.add_argument(
        "--slug",
        action="append",
        default=None,
        type=Path,
        help="preserve slug directory; repeat for another. Overrides --entries.",
    )
    parser.add_argument(
        "--entries",
        type=Path,
        default=None,
        help="directory of slug subdirectories, used when --slug is omitted",
    )
    parser.add_argument("--out", type=Path, default=None, help="rollup JSON to write")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="maximum leaves to count from each directory",
    )
    args = parser.parse_args(argv)
    limit = _limit(args.limit)
    directories = _directories(args.slug, args.entries)
    destination = (
        Path(args.out) if args.out is not None else data_root() / "query" / "aggregates.json"
    )
    document = rollup(directories, limit=limit, progress=_progress)
    write_rollup(destination, document)
    roles = {
        row["role"]: row["leaves"]
        for row in document["by_issuer_role"]["rows"]
        if isinstance(row, dict)
    }
    print(
        f"leaves {document['leaves']} grade {document['grade']} "
        f"root {roles.get('root', 0)} intermediate {roles.get('intermediate', 0)} "
        f"tlds {document['by_tld']['distinct']}"
    )
    print(destination)
    return 0


def _progress(leaves: int) -> None:
    print(f"leaves {leaves}", flush=True)


def _directories(slugs: list[Path] | None, entries: Path | None) -> list[Path]:
    if slugs:
        return [Path(path) for path in slugs]
    root = Path(entries) if entries is not None else data_root() / "entries"
    if not root.is_dir():
        raise SystemExit(f"no entries directory at {root}")
    return sorted((path for path in root.iterdir() if path.is_dir()), key=lambda path: path.name)


def _limit(value: object) -> int | None:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise SystemExit("--limit must be a non-negative integer")
    return value


if __name__ == "__main__":
    raise SystemExit(main())
