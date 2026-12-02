"""Build a ``certledger.ca-catalog/1`` from stored harvest entries.

Reads CLE1 shards under ``CERTLEDGER_DATA/entries/<slug>/`` (magic ``CLE1``, header ``>QII``:
index, leaf length, extra length). This is the temporary reader until a harvest iterator exists.
It does not open a socket, and it does not stop a preserve job: shards are read from the start and
the run stops at ``--limit``.

Each entry goes through ``attribution.attribute_bytes``. Issuer edges are signed only when that
check verified; every other chain edge is chain-asserted. The JSON is written under
``CERTLEDGER_DATA/artifacts/``.

  python tools/build_ca_catalog.py --slug digicert-sphinx2026h1 --limit 2000
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import os
import struct
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "asn1core"))
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent / "pkix"))
sys.path.insert(0, str(ROOT.parent / "sigwire"))
sys.path.insert(0, str(ROOT.parent / "idnawire"))
sys.path.insert(0, str(ROOT))

from certledger import __version__  # noqa: E402
from certledger.catalog import Catalog, counts, document, render, validate  # noqa: E402
from certledger.datapath import data_root  # noqa: E402

RECORD_MAGIC = b"CLE1"
RECORD_HEADER = struct.Struct(">QII")


def iter_cle1(path: Path, limit: int):
    """Yield ``(index, leaf, extra)`` from one shard, at most ``limit`` records.

    A short read is reported and stops the shard. A preserve job appending a later shard is not
    touched when ``limit`` is reached inside an earlier one.
    """
    yielded = 0
    with path.open("rb") as handle:
        while yielded < limit:
            magic = handle.read(4)
            if magic == b"":
                return
            if magic != RECORD_MAGIC:
                raise ValueError(f"{path}: bad magic at record {yielded}")
            header = handle.read(RECORD_HEADER.size)
            if len(header) != RECORD_HEADER.size:
                raise ValueError(f"{path}: truncated header at record {yielded}")
            index, leaf_len, extra_len = RECORD_HEADER.unpack(header)
            leaf = handle.read(leaf_len)
            extra = handle.read(extra_len)
            if len(leaf) != leaf_len or len(extra) != extra_len:
                raise ValueError(f"{path}: truncated record at index {index}")
            yield index, leaf, extra
            yielded += 1


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def load_cursor(path: Path) -> dict:
    document_json = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(document_json, dict):
        raise ValueError(f"{path}: cursor is not an object")
    return document_json


def log_bytes(cursor: dict) -> bytes:
    raw = cursor.get("log_id")
    if not isinstance(raw, str) or raw.strip() == "":
        raise ValueError("cursor has no log_id")
    try:
        decoded = base64.b64decode(raw, validate=True)
    except ValueError as exc:
        raise ValueError("cursor log_id is not base64") from exc
    if len(decoded) != 32:
        raise ValueError(f"cursor log_id is {len(decoded)} bytes, not 32")
    return decoded


def atomic_write(path: Path, payload: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def build(slug: str, limit: int) -> tuple[dict, Path]:
    slug_dir = data_root() / "entries" / slug
    cursor_path = slug_dir / "cursor.json"
    if not cursor_path.is_file():
        raise ValueError(f"no cursor at {cursor_path}")
    cursor = load_cursor(cursor_path)
    if "tiles" in str(cursor.get("schema", "")):
        raise ValueError(
            f"{slug} is a tile capture ({cursor.get('schema')}); this tool reads CLE1 shards"
        )
    shards = sorted(slug_dir.glob("shard-*.cle1"))
    if not shards:
        raise ValueError(f"no CLE1 shards in {slug_dir}")
    origin = cursor.get("origin") or cursor.get("url")
    if not isinstance(origin, str) or origin.strip() == "":
        raise ValueError("cursor has no origin url")

    log_id = log_bytes(cursor)
    catalog = Catalog()
    catalog.note_log(log_id, origin.strip())
    catalog.note(
        f"built from the first {limit} stored entries of {slug}; not a complete walk of the log"
    )
    remaining = limit
    for shard in shards:
        if remaining <= 0:
            break
        for index, leaf, extra in iter_cle1(shard, remaining):
            catalog.observe(log_id, index, leaf, extra)
            remaining -= 1
            read = limit - remaining
            if read % 500 == 0:
                print(f"read {read}", flush=True)
    command = "python tools/build_ca_catalog.py " + " ".join(sys.argv[1:])
    doc = document(catalog, written_utc=utc_now(), command=command, version=__version__)
    problems = validate(doc)
    if problems:
        raise ValueError("catalog failed validate:\n" + "\n".join(problems))
    out = data_root() / "artifacts" / f"ca-catalog-1-{slug}-limit{limit}.json"
    atomic_write(out, render(doc).encode("utf-8"))
    return doc, out


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slug", required=True)
    parser.add_argument(
        "--limit", type=int, default=2000, help="entries to read, from the first shard on"
    )
    args = parser.parse_args(argv)
    if args.limit < 1:
        print("--limit must be a positive integer", file=sys.stderr)
        return 2
    try:
        doc, path = build(args.slug, args.limit)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        print(str(exc), file=sys.stderr)
        return 1
    summary = counts(doc)
    print(f"wrote {path}")
    print(f"entries_read {doc['entries_read']}")
    print(f"unique_cas {summary['cas']}")
    print(f"unique_spkis {summary['spkis']}")
    print(f"chain_only_cas {summary['chain_only_cas']}")
    print(f"signed_edges {summary['signed_edges']} ({summary['signed_showings']} showings)")
    print(
        f"chain_asserted_edges {summary['chain_asserted_edges']} "
        f"({summary['chain_asserted_showings']} showings)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
