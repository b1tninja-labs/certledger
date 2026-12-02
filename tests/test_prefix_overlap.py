"""Prefix overlap on synthetic CLE1 shards.

Two stores in ``tmp_path``. One certificate is in both, with a different leaf
timestamp on each side, so a leaf-hash join would miss it. A precert whose TBS
bytes equal that certificate stays a different key. Nothing here is a captured
log, and nothing is read from ``CERTLEDGER_DATA``.
"""

from __future__ import annotations

import hashlib
import importlib.util
import struct
import sys
from pathlib import Path
from typing import Any

from ctspy.entry import PrecertEntry, TimestampedEntry, X509Entry

TOOL = Path(__file__).resolve().parents[1] / "tools" / "measure_prefix_overlap.py"

SHARED = b"\x30\x03\x01\x02\x03"
LEFT_ONLY = b"\x30\x03\x0a\x0b\x0c"
RIGHT_ONLY = b"\x30\x03\x0d\x0e\x0f"
ISSUER_KEY_HASH = b"\x11" * 32


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("measure_prefix_overlap", TOOL)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {TOOL}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


overlap = _load()


def _pack(index: int, leaf: bytes) -> bytes:
    return b"CLE1" + struct.pack(">QII", index, len(leaf), 0) + leaf


def _x509(certificate: bytes, timestamp: int) -> bytes:
    return b"\x00\x00" + TimestampedEntry(timestamp, X509Entry(certificate), b"").transcript()


def _precert(tbs: bytes, timestamp: int) -> bytes:
    entry = TimestampedEntry(timestamp, PrecertEntry(ISSUER_KEY_HASH, tbs), b"")
    return b"\x00\x00" + entry.transcript()


def _shard(directory: Path, name: str, records: list[tuple[int, bytes]]) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    blob = b"".join(_pack(index, leaf) for index, leaf in records)
    (directory / name).write_bytes(blob)


def test_one_shared_certificate_sets_the_ratio(tmp_path: Path) -> None:
    """shared/min(left, right) over distinct identities, precert kept apart from the final."""
    left = tmp_path / "left-log"
    right = tmp_path / "right-log"
    shared_left = _x509(SHARED, 1_700_000_000_000)
    shared_right = _x509(SHARED, 1_700_000_111_111)
    precert = _precert(SHARED, 1_700_000_000_050)
    _shard(
        left,
        "shard-000000.cle1",
        [
            (0, shared_left),
            (1, _x509(LEFT_ONLY, 1_700_000_000_001)),
            (2, precert),
        ],
    )
    _shard(
        right, "shard-000000.cle1", [(0, shared_right), (1, _x509(RIGHT_ONLY, 1_700_000_222_222))]
    )

    same = overlap.entry_identity(shared_left)
    other_time = overlap.entry_identity(shared_right)
    precert_key = overlap.entry_identity(precert)
    assert same == ("x509", hashlib.sha256(SHARED).digest())
    assert same == other_time
    assert precert_key == ("precert", hashlib.sha256(SHARED).digest())
    assert precert_key != same

    result = overlap.measure(left, right, left="left-log", right="right-log", limit=5000)
    assert result.shared == 1
    assert result.left_only == 2
    assert result.right_only == 1
    assert result.left.distinct == 3
    assert result.right.distinct == 2
    assert result.denominator == 2
    assert result.ratio == 0.5
    assert result.left.read == 3
    assert result.right.read == 2
    assert result.left.unreadable == 0

    text = overlap.format_report(result)
    assert "shared=1\n" in text
    assert "left_only=2\n" in text
    assert "right_only=1\n" in text
    assert "ratio=0.500000 shared/min(left,right)=1/2\n" in text


def test_cli_limit_is_the_index_prefix(tmp_path: Path, capsys: Any) -> None:
    """``--limit 1`` keeps index 0 only, so the two sides are the one shared certificate."""
    entries = tmp_path / "entries"
    left = entries / "left-log"
    right = entries / "right-log"
    _shard(
        left,
        "shard-000000.cle1",
        [(0, _x509(SHARED, 10)), (1, _x509(LEFT_ONLY, 11))],
    )
    _shard(
        right,
        "shard-000001.cle1",
        [(0, _x509(SHARED, 99)), (1, _x509(RIGHT_ONLY, 100))],
    )
    code = overlap.main(
        ["--left", "left-log", "--right", "right-log", "--entries", str(entries), "--limit", "1"]
    )
    assert code == 0
    out = capsys.readouterr().out
    assert "shared=1\n" in out
    assert "left_only=0\n" in out
    assert "right_only=0\n" in out
    assert "ratio=1.000000 shared/min(left,right)=1/1\n" in out
    assert "read=1 " in out
