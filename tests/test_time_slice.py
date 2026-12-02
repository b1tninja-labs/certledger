"""A time slice closes on each log's own merge delay and counts stored leaves.

Nothing here fetches, and nothing reads `CERTLEDGER_DATA`. The index is a file under
`tmp_path`.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

from certledger.entries import leaf_timestamp_ms
from certledger.queryschema import connect, forbidden_strings
from certledger.timeslice import cohort, plan

_ROOT = "ab" * 32
_START = 1_700_000_000_000
_END = _START + 86_400_000
_MMD = 86_400_000


def test_a_leaf_that_does_not_parse_has_no_timestamp() -> None:
    assert leaf_timestamp_ms(b"\x00\x00") is None


def test_a_slice_closes_only_when_the_head_is_past_the_merge_delay() -> None:
    decided = plan(
        _START,
        _END,
        [
            {
                "slug": "ready",
                "mmd_ms": _MMD,
                "cursor": 10,
                "heads": [
                    {"tree_size": 40, "timestamp": _END + _MMD - 1, "root_hash": _ROOT},
                    {"tree_size": 50, "timestamp": _END + _MMD, "root_hash": "cd" * 32},
                    {"tree_size": 80, "timestamp": _END + _MMD + 5_000, "root_hash": "ef" * 32},
                ],
            },
            {
                "slug": "early",
                "mmd_ms": _MMD,
                "cursor": 0,
                "heads": [{"tree_size": 20, "timestamp": _END + _MMD - 1, "root_hash": _ROOT}],
            },
            {
                "slug": "undeclared",
                "heads": [{"tree_size": 20, "timestamp": _END + _MMD, "root_hash": _ROOT}],
            },
            {
                "slug": "shrunk",
                "mmd_ms": _MMD,
                "cursor": 100,
                "heads": [{"tree_size": 90, "timestamp": _END + _MMD + 1, "root_hash": _ROOT}],
            },
        ],
    )
    assert decided["may_claim_absent"] is False
    assert decided["closed"] == 1
    assert decided["pending"] == 1
    assert decided["unknown"] == 1
    assert decided["refused"] == 1
    by_slug = {item["slug"]: item for item in decided["logs"]}
    ready = by_slug["ready"]
    assert ready["status"] == "closed"
    assert ready["read_from"] == 10
    assert ready["read_to"] == 50
    assert ready["head"]["root_hash"] == "cd" * 32
    assert by_slug["early"]["status"] == "pending"
    assert by_slug["early"]["read_to"] is None
    assert by_slug["undeclared"]["status"] == "unknown"
    assert by_slug["shrunk"]["status"] == "refused"
    assert forbidden_strings(decided) == []


def test_a_cohort_counts_closed_logs_and_keeps_the_absence_flag_false(tmp_path: Path) -> None:
    decided = plan(
        _START,
        _END,
        [
            _closed("argon", 0, 10),
            _closed("xenon", 0, 10),
        ],
    )
    connection = connect(tmp_path / "index.sqlite")
    shared = b"\x11" * 32
    only = b"\x22" * 32
    _leaf(connection, "argon", 1, shared, _START + 1_000)
    _leaf(connection, "xenon", 2, shared, _START + 2_000)
    _leaf(connection, "argon", 3, only, _START + 3_000)
    _leaf(connection, "argon", 4, b"\x33" * 32, _START - 1)
    _leaf(connection, "xenon", 5, b"\x44" * 32, _END)
    _leaf(connection, "argon", 6, b"\x55" * 32, None)
    connection.commit()

    counted = cohort(connection, decided)
    connection.close()

    assert counted["may_claim_absent"] is False
    assert counted["closed_logs"] == 2
    assert counted["identities"] == 2
    assert counted["seen_in"] == [
        {"logs": 1, "identities": 1},
        {"logs": 2, "identities": 1},
    ]
    assert counted["late"] == 1
    assert counted["ahead"] == 1
    assert counted["untimed"] == 1
    assert forbidden_strings(counted) == []


def _closed(slug: str, cursor: int, tree_size: int) -> dict[str, object]:
    return {
        "slug": slug,
        "mmd_ms": _MMD,
        "cursor": cursor,
        "heads": [{"tree_size": tree_size, "timestamp": _END + _MMD, "root_hash": _ROOT}],
    }


def _leaf(
    connection: sqlite3.Connection,
    slug: str,
    index: int,
    identity: bytes,
    stamp: int | None,
) -> None:
    connection.execute(
        "INSERT INTO leaves (log_slug, leaf_index, identity, entry_type, issuer_authenticated, timestamp_ms) "
        "VALUES (?, ?, ?, 'x509', 0, ?)",
        (slug, index, identity, stamp),
    )
