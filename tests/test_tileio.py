"""Preserved Static CT tiles are readable without the download that wrote them.

The tile bytes are built in ``tmp_path`` with ctspy's ``TimestampedEntry`` transcript.
Nothing here is a captured log, and nothing is large enough to be mistaken for
``CERTLEDGER_DATA``.
"""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from ctspy.entry import TimestampedEntry, X509Entry
from ctspy.transcript import TranscriptError

from certledger.tileio import (
    TILE_CURSOR_SCHEMA,
    TileFormatError,
    iter_tile_files,
    iter_tile_leaves,
    load_tile_cursor,
)


def _leaf_bytes(n: int) -> bytes:
    """One synthetic ``TileLeaf``: an x509 entry plus a one-fingerprint chain.

    The certificate is invented and is only long enough for the opaque field.
    ``extensions`` carries static-ct-api's ``leaf_index`` (type 0, 40 bits) so the
    parsed leaf can be told apart from its neighbour.
    """
    certificate = bytes([0x30, 0x03, 0x02, 0x01, n & 0xFF])
    extensions = b"\x00" + (5).to_bytes(2, "big") + n.to_bytes(5, "big")
    entry = TimestampedEntry(
        timestamp=1_700_000_000_000 + n,
        entry=X509Entry(certificate=certificate),
        extensions=extensions,
    )
    fingerprint = hashlib.sha256(f"issuer {n}".encode()).digest()
    return entry.transcript() + len(fingerprint).to_bytes(2, "big") + fingerprint


def _tiles(slug_dir: Path) -> Path:
    directory = slug_dir / "tiles"
    directory.mkdir(parents=True, exist_ok=True)
    return directory


def test_tile_files_follow_the_index_then_the_width(tmp_path: Path) -> None:
    tiles = _tiles(tmp_path)
    tiles.joinpath("tile-data-00000010.bin").write_bytes(b"later")
    tiles.joinpath("tile-data-00000002.p10.bin").write_bytes(b"wide")
    tiles.joinpath("tile-data-00000002.bin").write_bytes(b"full")
    tiles.joinpath("tile-data-00000002.p9.bin").write_bytes(b"narrow")
    tiles.joinpath("tile-data-00000002.p0.bin").write_bytes(b"zero width")
    tiles.joinpath("tile-data-00000002.p01.bin").write_bytes(b"leading zero")
    tiles.joinpath("tile-data-00000008.bin.tmp").write_bytes(b"still writing")
    tiles.joinpath("tile-data-8.bin").write_bytes(b"unpadded")
    tiles.joinpath("readme.bin").write_bytes(b"not a tile")
    nested = tiles / "nested"
    nested.mkdir()
    nested.joinpath("tile-data-00000000.bin").write_bytes(b"nested")

    assert [path.name for path in iter_tile_files(tmp_path)] == [
        "tile-data-00000002.bin",
        "tile-data-00000002.p9.bin",
        "tile-data-00000002.p10.bin",
        "tile-data-00000010.bin",
    ]


def test_missing_tile_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="no tile directory"):
        list(iter_tile_files(tmp_path))
    with pytest.raises(FileNotFoundError, match="no tile directory"):
        list(iter_tile_leaves(tmp_path / "missing"))


def test_leaves_come_out_in_tile_order(tmp_path: Path) -> None:
    tiles = _tiles(tmp_path)
    tiles.joinpath("tile-data-00000002.bin").write_bytes(_leaf_bytes(200))
    tiles.joinpath("tile-data-00000000.bin").write_bytes(_leaf_bytes(0) + _leaf_bytes(1))
    tiles.joinpath("tile-data-00000001.p1.bin").write_bytes(_leaf_bytes(100))
    tiles.joinpath("tile-data-00000003.bin.tmp").write_bytes(_leaf_bytes(300))

    found = list(iter_tile_leaves(tmp_path))
    assert [(tile, position) for tile, position, _leaf in found] == [
        (0, 0),
        (0, 1),
        (1, 0),
        (2, 0),
    ]
    by_index = {(tile, position): leaf for tile, position, leaf in found}
    assert by_index[0, 0].leaf_index == 0
    assert by_index[0, 1].leaf_index == 1
    assert by_index[1, 0].leaf_index == 100
    assert by_index[2, 0].leaf_index == 200
    assert by_index[0, 1].timestamped_entry.timestamp == 1_700_000_000_001
    assert by_index[1, 0].chain == (hashlib.sha256(b"issuer 100").digest(),)
    assert by_index[1, 0].pre_certificate is None


def test_a_tile_that_does_not_parse_raises(tmp_path: Path) -> None:
    tiles = _tiles(tmp_path)
    tiles.joinpath("tile-data-00000000.bin").write_bytes(_leaf_bytes(0))
    tiles.joinpath("tile-data-00000001.bin").write_bytes(b"")

    found = iter_tile_leaves(tmp_path)
    tile_index, position, leaf = next(found)
    assert (tile_index, position, leaf.leaf_index) == (0, 0, 0)
    with pytest.raises(TranscriptError, match="at least one entry"):
        next(found)


def test_load_tile_cursor(tmp_path: Path) -> None:
    payload = {
        "schema": TILE_CURSOR_SCHEMA,
        "kind": "static-ct-api",
        "monitoring_url": "https://log.example.test/tiles",
        "next_tile": 3,
        "tiles_written": 3,
        "checkpoint_verified": False,
        "transport_verified": False,
    }
    (tmp_path / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")
    loaded = load_tile_cursor(tmp_path)
    assert loaded["schema"] == TILE_CURSOR_SCHEMA
    assert loaded["next_tile"] == 3
    assert loaded["checkpoint_verified"] is False
    assert loaded["transport_verified"] is False
    assert loaded["monitoring_url"] == "https://log.example.test/tiles"


def test_tile_cursor_schema_is_the_tiles_cursor(tmp_path: Path) -> None:
    path = tmp_path / "cursor.json"
    path.write_text(
        json.dumps({"schema": "certledger.preserve-cursor/1", "next_index": 1}),
        encoding="utf-8",
    )
    with pytest.raises(TileFormatError, match="schema"):
        load_tile_cursor(tmp_path)
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(TileFormatError, match="not an object"):
        load_tile_cursor(tmp_path)
    path.write_text("{", encoding="utf-8")
    with pytest.raises(TileFormatError, match="JSONDecodeError"):
        load_tile_cursor(tmp_path)
    with pytest.raises(FileNotFoundError, match=r"cursor\.json"):
        load_tile_cursor(tmp_path / "absent")
