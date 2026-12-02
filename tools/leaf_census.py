"""Census leaf public keys in preserved CLE1 shards or static-CT tiles.

Reads ``CERTLEDGER_DATA/entries/<slug>/`` and writes
``CERTLEDGER_DATA/leaf-shards/<slug>/key-census.json``. Unscreenable keys (P-521, RSA,
compressed points, unnamed curves, anything else) can also be written as concatenated
SubjectPublicKeyInfo PEM with a ``certledger.leaf-shard-meta/1`` sidecar. Screenable P-256
and P-384 keys are counted only. No fixed-width emitm records are written: curve_id and
flags are unset. No weak-key verdict is stored.

A short tail on a shard that is still being appended stops the read; the next run continues
from the last complete record. This tool does not fetch and does not lock the shard files.

  python tools/leaf_census.py digicert-sphinx2026h1 sectigo-sabre2026h2 --limit 2000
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
from certledger.leafcensus import run_census  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "slugs",
        nargs="*",
        help="entry-directory slug, for example digicert-sphinx2026h1",
    )
    parser.add_argument("--slug", action="append", default=[], help="slug, repeatable")
    parser.add_argument(
        "--limit",
        type=int,
        default=None,
        help="max new leaves to read per slug this run (default: until stored bytes run out)",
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
    if args.limit is not None and args.limit < 0:
        raise SystemExit("--limit must be >= 0")
    if args.checkpoint < 0:
        raise SystemExit("--checkpoint must be >= 0")
    slugs = [*args.slugs, *args.slug]
    if not slugs:
        raise SystemExit("name at least one slug")

    root = data_root(ensure=True)
    entries = root / "entries"
    print(f"CERTLEDGER_DATA={root}", flush=True)
    command = "python tools/leaf_census.py " + " ".join(sys.argv[1:] if argv is None else argv)
    code = 0
    for slug in slugs:
        entry_dir = entries / slug
        if not entry_dir.is_dir():
            print(f"{slug}: no entry directory at {entry_dir}", flush=True)
            code = 1
            continue

        def progress(n: int, *, slug: str = slug) -> None:
            print(f"{slug}: {n} new leaves", flush=True)

        result = run_census(
            entry_dir,
            root / "leaf-shards" / slug,
            limit=args.limit,
            command=command,
            write_pem=not args.no_pem,
            fresh=args.fresh,
            checkpoint_every=args.checkpoint,
            on_progress=progress,
        )
        print(result.report, flush=True)
        print(flush=True)
        code = max(code, result.exit_code)
    return code


if __name__ == "__main__":
    raise SystemExit(main())
