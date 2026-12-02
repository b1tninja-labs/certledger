"""`cl.query-cover`: a preserve cursor is a budget, never a complete tree.

Cursors are files under `tmp_path`. Nothing here reads `CERTLEDGER_DATA`.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from certledger.harvestio import CURSOR_SCHEMA
from certledger.querycover import coverage_from_cursors
from certledger.queryschema import COVER_SCHEMA
from certledger.tileio import TILE_CURSOR_SCHEMA


def _write(directory: Path, payload: object) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")
    return directory


def test_a_cursor_is_a_partial_prefix_and_never_a_complete_tree(tmp_path: Path) -> None:
    # Both budgets equal the tree size on the cursor, and the verified flags are true.
    entries = _write(
        tmp_path / "entries-log",
        {
            "schema": CURSOR_SCHEMA,
            "next_index": 100,
            "head": {"tree_size": 100, "signature_verified": True},
            "transport_verified": True,
        },
    )
    tiles = _write(
        tmp_path / "tiles-log",
        {
            "schema": TILE_CURSOR_SCHEMA,
            "next_tile": 4,
            "checkpoint": {"tree_size": 4, "checkpoint_verified": True},
            "checkpoint_verified": True,
            "transport_verified": True,
        },
    )
    document = coverage_from_cursors([tiles, entries])
    assert document == {
        "schema": COVER_SCHEMA,
        "state": "partial",
        "may_claim_absent": False,
        "logs": [
            {
                "log_slug": "entries-log",
                "kind": "entries",
                "stored_through": 100,
                "tree_size": 100,
                "complete": False,
            },
            {
                "log_slug": "tiles-log",
                "kind": "tiles",
                "stored_through": 4,
                "tree_size": 4,
                "complete": False,
            },
        ],
    }
    assert list(document) == ["schema", "state", "may_claim_absent", "logs"]
    assert all(row["complete"] is False for row in document["logs"])


def test_all_zero_cursors_and_an_empty_list_are_not_walked(tmp_path: Path) -> None:
    entries = _write(
        tmp_path / "alpha",
        {"schema": CURSOR_SCHEMA, "next_index": 0, "head": {"tree_size": 40}},
    )
    tiles = _write(
        tmp_path / "beta",
        {"schema": TILE_CURSOR_SCHEMA, "next_tile": 0, "checkpoint": {"tree_size": 0}},
    )
    assert coverage_from_cursors([tiles, entries]) == {
        "schema": COVER_SCHEMA,
        "state": "not-walked",
        "may_claim_absent": False,
        "logs": [
            {
                "log_slug": "alpha",
                "kind": "entries",
                "stored_through": 0,
                "tree_size": 40,
                "complete": False,
            },
            {
                "log_slug": "beta",
                "kind": "tiles",
                "stored_through": 0,
                "tree_size": 0,
                "complete": False,
            },
        ],
    }
    assert coverage_from_cursors([]) == {
        "schema": COVER_SCHEMA,
        "state": "not-walked",
        "may_claim_absent": False,
        "logs": [],
    }


def test_a_missing_cursor_json_does_not_raise_and_is_unknown(tmp_path: Path) -> None:
    missing = tmp_path / "not-yet"
    missing.mkdir()
    assert coverage_from_cursors([missing]) == {
        "schema": COVER_SCHEMA,
        "state": "not-walked",
        "may_claim_absent": False,
        "logs": [
            {
                "log_slug": "not-yet",
                "kind": "unknown",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            }
        ],
    }


def test_a_bad_cursor_does_not_raise(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    pauses: list[float] = []

    def _no_sleep(seconds: float) -> None:
        pauses.append(seconds)

    monkeypatch.setattr("certledger.querycover.time.sleep", _no_sleep)
    good = _write(
        tmp_path / "good",
        {"schema": CURSOR_SCHEMA, "next_index": 2, "head": {"tree_size": 9}},
    )
    torn = tmp_path / "torn"
    torn.mkdir()
    (torn / "cursor.json").write_text("{", encoding="utf-8")
    alien = _write(
        tmp_path / "alien",
        {
            "schema": "certledger.not-a-preserve-cursor/1",
            "next_index": 8,
            "head": {"tree_size": 8},
        },
    )
    array = _write(tmp_path / "array", [])
    assert coverage_from_cursors([torn, alien, good, array]) == {
        "schema": COVER_SCHEMA,
        "state": "partial",
        "may_claim_absent": False,
        "logs": [
            {
                "log_slug": "alien",
                "kind": "unknown",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "array",
                "kind": "unknown",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "good",
                "kind": "entries",
                "stored_through": 2,
                "tree_size": 9,
                "complete": False,
            },
            {
                "log_slug": "torn",
                "kind": "unknown",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            },
        ],
    }
    assert len(pauses) == 2


def test_negative_and_non_int_counters_become_zero_or_none(tmp_path: Path) -> None:
    bare = _write(tmp_path / "bare", {"schema": CURSOR_SCHEMA, "next_index": 1, "head": None})
    flag = _write(
        tmp_path / "flag",
        {
            "schema": CURSOR_SCHEMA,
            "next_index": True,
            "head": {"tree_size": False},
            "transport_verified": True,
        },
    )
    frac = _write(
        tmp_path / "frac",
        {
            "schema": TILE_CURSOR_SCHEMA,
            "next_tile": 1.5,
            "checkpoint": {"tree_size": 10.0},
            "checkpoint_verified": True,
        },
    )
    fresh = _write(
        tmp_path / "fresh",
        {"schema": CURSOR_SCHEMA, "head": {"tree_size": 10}},
    )
    listed = _write(
        tmp_path / "listed",
        {"schema": CURSOR_SCHEMA, "next_index": 2, "head": [{"tree_size": 2}]},
    )
    neg = _write(
        tmp_path / "neg",
        {
            "schema": CURSOR_SCHEMA,
            "next_index": -5,
            "head": {"tree_size": -1},
            "transport_verified": True,
        },
    )
    opened = _write(
        tmp_path / "opened",
        {"schema": TILE_CURSOR_SCHEMA, "next_tile": 3, "checkpoint": {}},
    )
    text = _write(
        tmp_path / "text",
        {"schema": CURSOR_SCHEMA, "next_index": "4", "head": "nope"},
    )
    assert coverage_from_cursors([text, neg, opened, listed, fresh, frac, flag, bare]) == {
        "schema": COVER_SCHEMA,
        "state": "partial",
        "may_claim_absent": False,
        "logs": [
            {
                "log_slug": "bare",
                "kind": "entries",
                "stored_through": 1,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "flag",
                "kind": "entries",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "frac",
                "kind": "tiles",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "fresh",
                "kind": "entries",
                "stored_through": 0,
                "tree_size": 10,
                "complete": False,
            },
            {
                "log_slug": "listed",
                "kind": "entries",
                "stored_through": 2,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "neg",
                "kind": "entries",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "opened",
                "kind": "tiles",
                "stored_through": 3,
                "tree_size": None,
                "complete": False,
            },
            {
                "log_slug": "text",
                "kind": "entries",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
            },
        ],
    }
