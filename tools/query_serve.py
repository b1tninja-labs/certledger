"""Serve the local query index on a loopback address. This tool does not fetch.

``--index`` defaults to ``data_root() / "query" / "index.sqlite"``. ``--entries``
defaults to ``data_root() / "entries"``, and coverage is every immediate
subdirectory of that directory. ``--retention`` defaults to ``retention.json``
beside the index. ``--status`` is ``ops-status.json`` in that retention file's
directory when ``--retention`` is passed. When neither ``--status`` nor
``--retention`` is passed, ``/admin/status`` still renders and a post is
refused. ``--catalog`` is a ``certledger.ca-catalog/1`` JSON file for
``GET /cas/tree``. When ``--catalog`` is omitted, that page still renders
with grade ``unbuilt``. ``--host`` defaults to ``127.0.0.1`` and ``--port``
to 8765.
A host other than ``127.0.0.1`` or ``::1`` is refused before a socket is bound.
This tool does not build the index and does not delete stored certificates.

  python tools/query_serve.py
  python tools/query_serve.py --index path/to/index.sqlite --entries path/to/entries
"""

from __future__ import annotations

import argparse
import sys
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "asn1core"))
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent / "pkix"))
sys.path.insert(0, str(ROOT.parent / "idnawire"))
sys.path.insert(0, str(ROOT.parent / "sigwire"))
sys.path.insert(0, str(ROOT))

from certledger.datapath import data_root  # noqa: E402
from certledger.errors import CertLedgerError  # noqa: E402
from certledger.opsstatus import configured_status_path  # noqa: E402
from certledger.querycover import coverage_from_cursors  # noqa: E402
from certledger.queryrollup import read_rollup  # noqa: E402
from certledger.queryserve import listening  # noqa: E402

_LOOPBACK = frozenset({"127.0.0.1", "::1"})


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Serve a local query index on loopback. Does not fetch."
    )
    parser.add_argument(
        "--index",
        type=Path,
        default=None,
        help="sqlite index to read (default: data_root()/query/index.sqlite)",
    )
    parser.add_argument(
        "--entries",
        type=Path,
        default=None,
        help="directory of preserve slug subdirectories (default: data_root()/entries)",
    )
    parser.add_argument("--host", default="127.0.0.1", help="loopback address to bind")
    parser.add_argument("--port", type=int, default=8765, help="TCP port to bind")
    parser.add_argument(
        "--retention",
        type=Path,
        default=None,
        help="retention policy JSON (default: retention.json beside the index)",
    )
    parser.add_argument(
        "--status",
        type=Path,
        default=None,
        help=(
            "operator status JSON (default: ops-status.json beside --retention "
            "when that flag is set; otherwise the page renders and a post is refused)"
        ),
    )
    parser.add_argument(
        "--catalog",
        type=Path,
        default=None,
        help=(
            "certledger.ca-catalog/1 JSON for /cas/tree "
            "(omitted: the page renders with grade unbuilt)"
        ),
    )
    parser.add_argument(
        "--aggregates",
        type=Path,
        default=None,
        help="rollup JSON (default: aggregates.json beside the index, when that file exists)",
    )
    args = parser.parse_args(argv)
    host = args.host
    if not isinstance(host, str) or host not in _LOOPBACK:
        shown = host if isinstance(host, str) else repr(host)
        print(
            f"{shown} is not a loopback address. This reader binds only to 127.0.0.1 or ::1.",
            file=sys.stderr,
        )
        return 2
    index = Path(args.index) if args.index is not None else data_root() / "query" / "index.sqlite"
    entries = Path(args.entries) if args.entries is not None else data_root() / "entries"
    if not entries.is_dir():
        print(f"no entries directory at {entries}", file=sys.stderr)
        return 2
    if not index.is_file():
        print(f"no query index at {index}", file=sys.stderr)
        return 2
    catalog = Path(args.catalog) if args.catalog is not None else None
    if catalog is not None and not catalog.is_file():
        print(f"no catalog at {catalog}", file=sys.stderr)
        return 2
    directories = sorted(
        (item for item in entries.iterdir() if item.is_dir()), key=lambda item: item.name
    )
    coverage = coverage_from_cursors(directories)
    aggregates_path = (
        Path(args.aggregates) if args.aggregates is not None else index.parent / "aggregates.json"
    )
    aggregates = None
    if args.aggregates is not None or aggregates_path.is_file():
        try:
            aggregates = read_rollup(aggregates_path)
        except CertLedgerError as exc:
            print(exc, file=sys.stderr)
            return 2
    try:
        retention = (
            Path(args.retention) if args.retention is not None else index.parent / "retention.json"
        )
        status_flag = args.status if isinstance(args.status, Path) else None
        retention_flag = args.retention if isinstance(args.retention, Path) else None
        with listening(
            index,
            coverage,
            host=host,
            port=args.port,
            aggregates=aggregates,
            entries=entries,
            retention_path=retention,
            status_path=configured_status_path(status_flag, retention_flag),
            catalog_path=catalog,
        ) as (
            bound_host,
            bound_port,
        ):
            print(f"listening on {bound_host} port {bound_port}", flush=True)
            try:
                threading.Event().wait()
            except KeyboardInterrupt:
                return 0
    except CertLedgerError as exc:
        print(exc, file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
