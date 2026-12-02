"""Preserve shards are readable without the harvest that wrote them.

The bytes are built in ``tmp_path``. Nothing here is a captured log, and nothing is large enough
to be mistaken for ``CERTLEDGER_DATA``.
"""

from __future__ import annotations

import base64
import json
import re
import struct
from pathlib import Path

import pytest
from ctspy import merkle

from certledger.harvestio import (
    CURSOR_SCHEMA,
    RECORD_MAGIC,
    HarvestFormatError,
    iter_cle1_file,
    iter_entry_records,
    iter_entry_store,
    load_cursor,
    parse_log_id,
    preserve_receipt,
    record_from_cle1,
)

_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")


def _pack(index: int, leaf: bytes, extra: bytes) -> bytes:
    """The on-disk frame, written out here so the reader cannot be the only definition of it."""
    return b"CLE1" + struct.pack(">QII", index, len(leaf), len(extra)) + leaf + extra


def test_cle1_file_yields_each_record(tmp_path: Path) -> None:
    leaf_0, extra_0 = b"leaf-zero", b"extra-zero"
    leaf_1, extra_1 = b"leaf-one-longer", b""
    leaf_2, extra_2 = b"", b"extra-only"
    raw = _pack(0, leaf_0, extra_0) + _pack(1, leaf_1, extra_1) + _pack(2, leaf_2, extra_2)
    assert raw[:4] == b"CLE1"
    assert RECORD_MAGIC == b"CLE1"
    index, leaf_len, extra_len = struct.unpack(">QII", raw[4:20])
    assert (index, leaf_len, extra_len) == (0, len(leaf_0), len(extra_0))
    assert raw[20 : 20 + leaf_len + extra_len] == leaf_0 + extra_0

    path = tmp_path / "shard-000000.cle1"
    path.write_bytes(raw)
    assert list(iter_cle1_file(path)) == [
        (0, leaf_0, extra_0),
        (1, leaf_1, extra_1),
        (2, leaf_2, extra_2),
    ]
    path.write_bytes(b"")
    assert list(iter_cle1_file(path)) == []


def test_entry_store_is_shards_in_order(tmp_path: Path) -> None:
    (tmp_path / "shard-000010.cle1").write_bytes(_pack(10, b"ten", b""))
    (tmp_path / "shard-000002.cle1").write_bytes(_pack(2, b"two", b""))
    (tmp_path / "shard-000000.cle1").write_bytes(_pack(0, b"zero", b"z"))
    # Unpadded names sort the other way as text (shard-10 before shard-2). The index wins.
    (tmp_path / "shard-10.cle1").write_bytes(_pack(11, b"also-ten", b""))
    (tmp_path / "shard-2.cle1").write_bytes(_pack(3, b"also-two", b""))
    (tmp_path / "readme.cle1").write_bytes(b"not a shard")
    (tmp_path / "shard-000001.cle1.tmp").write_bytes(_pack(99, b"partial", b""))
    nested = tmp_path / "nested"
    nested.mkdir()
    (nested / "shard-000001.cle1").write_bytes(_pack(1, b"nested", b""))

    assert list(iter_entry_store(tmp_path)) == [
        (0, b"zero", b"z"),
        (2, b"two", b""),
        (3, b"also-two", b""),
        (10, b"ten", b""),
        (11, b"also-ten", b""),
    ]


def test_missing_store_directory_raises(tmp_path: Path) -> None:
    with pytest.raises(FileNotFoundError, match="no entry store"):
        list(iter_entry_store(tmp_path / "missing"))
    with pytest.raises(FileNotFoundError, match="absent"):
        list(iter_cle1_file(tmp_path / "absent.cle1"))


@pytest.mark.parametrize(
    ("suffix", "message"),
    [
        (b"AB", "truncated header"),
        (b"CLE1\x00\x00", "truncated header"),
        (b"XXXX", "bad magic"),
        (b"CLE1" + struct.pack(">QII", 1, 4, 0) + b"no", "truncated leaf"),
        (b"CLE1" + struct.pack(">QII", 3, 1, 3) + b"Z", "truncated extra"),
    ],
)
def test_torn_or_bad_framing_raises(tmp_path: Path, suffix: bytes, message: str) -> None:
    path = tmp_path / "shard-000000.cle1"
    path.write_bytes(_pack(0, b"ok", b"") + suffix)
    found = iter_cle1_file(path)
    assert next(found) == (0, b"ok", b"")
    with pytest.raises(HarvestFormatError, match=message):
        next(found)


def test_load_cursor_and_log_id(tmp_path: Path) -> None:
    log_id = bytes(range(32))
    payload = {
        "schema": CURSOR_SCHEMA,
        "origin": "https://log.example.test/2026h1",
        "log_id": base64.b64encode(log_id).decode("ascii"),
        "next_index": 3,
        "transport_verified": False,
    }
    (tmp_path / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")
    loaded = load_cursor(tmp_path)
    assert loaded["schema"] == CURSOR_SCHEMA
    assert loaded["transport_verified"] is False
    assert loaded["next_index"] == 3
    assert parse_log_id(loaded["log_id"]) == log_id
    assert parse_log_id(log_id.hex()) == log_id
    assert parse_log_id(log_id) == log_id
    urlsafe = base64.urlsafe_b64encode(log_id).decode("ascii").rstrip("=")
    assert parse_log_id(urlsafe) == log_id
    with pytest.raises(HarvestFormatError, match="not 32"):
        parse_log_id(base64.b64encode(b"\x00" * 16).decode("ascii"))
    with pytest.raises(HarvestFormatError, match="not base64"):
        parse_log_id("!!!!")


def test_cursor_schema_is_the_preserve_cursor(tmp_path: Path) -> None:
    path = tmp_path / "cursor.json"
    path.write_text(
        json.dumps({"schema": "certledger.preserve-tiles-cursor/1"}),
        encoding="utf-8",
    )
    with pytest.raises(HarvestFormatError, match="schema"):
        load_cursor(tmp_path)
    path.write_text("[]", encoding="utf-8")
    with pytest.raises(HarvestFormatError, match="not an object"):
        load_cursor(tmp_path)
    path.write_text("{", encoding="utf-8")
    with pytest.raises(HarvestFormatError, match="JSONDecodeError"):
        load_cursor(tmp_path)
    with pytest.raises(FileNotFoundError, match=r"cursor\.json"):
        load_cursor(tmp_path / "absent")


def test_record_from_cle1_receipt_is_the_preserve_tool() -> None:
    log_id = bytes(range(32))
    leaf = b"not-a-leaf"
    record = record_from_cle1(
        7,
        leaf,
        b"not-extra",
        log_id=log_id,
        origin="https://log.example.test/2026h1",
        started_utc="2026-11-16T16:22:22Z",
    )
    assert record.index == 7
    assert record.log_id == log_id
    assert record.leaf == leaf
    assert record.entry_type == "opaque"
    assert record.parse_issue
    assert record.leaf_sha256 == merkle.leaf_hash(leaf)
    assert record.receipt.path_id == "tool:preserve"
    assert record.receipt.trust_class == "unauthenticated"
    assert record.receipt.started_utc == "2026-11-16T16:22:22Z"
    assert record.receipt.status == 200
    assert record.receipt.response_sha256 is None
    assert record.receipt.request_target == (
        "GET https://log.example.test/2026h1/ct/v1/get-entries"
    )
    stamped = preserve_receipt("https://log.example.test")
    assert _STAMP.fullmatch(stamped.started_utc)
    given = preserve_receipt("https://elsewhere.example", started_utc="2026-01-01T00:00:00Z")
    kept = record_from_cle1(
        1, b"x", b"y", log_id=log_id, receipt=given, origin="https://ignored.example"
    )
    assert kept.receipt is given
    assert kept.receipt.request_target == "GET https://elsewhere.example/ct/v1/get-entries"


def test_iter_entry_records_does_not_treat_transport_as_verified(tmp_path: Path) -> None:
    """A cursor flag cannot promote the receipt. transport_verified stays untrusted."""
    log_id = bytes(range(32))
    (tmp_path / "cursor.json").write_text(
        json.dumps(
            {
                "schema": CURSOR_SCHEMA,
                "origin": "https://sphinx.example.test/2026h1",
                "log_id": base64.b64encode(log_id).decode("ascii"),
                "started_utc": "2026-11-16T16:22:22Z",
                "transport_verified": True,
            }
        ),
        encoding="utf-8",
    )
    (tmp_path / "shard-000000.cle1").write_bytes(
        _pack(0, b"leaf-a", b"extra-a") + _pack(1, b"leaf-b", b"extra-b")
    )
    (tmp_path / "shard-000001.cle1").write_bytes(_pack(2, b"leaf-c", b"extra-c"))

    records = list(iter_entry_records(tmp_path))
    assert [(item.index, item.leaf) for item in records] == [
        (0, b"leaf-a"),
        (1, b"leaf-b"),
        (2, b"leaf-c"),
    ]
    assert {item.log_id for item in records} == {log_id}
    assert {item.receipt.path_id for item in records} == {"tool:preserve"}
    assert {item.receipt.trust_class for item in records} == {"unauthenticated"}
    assert {item.receipt.started_utc for item in records} == {"2026-11-16T16:22:22Z"}
    assert load_cursor(tmp_path)["transport_verified"] is True
