"""`cl.query-schema`: the local reader's on-disk contract refuses an absence claim.

Nothing here reads `CERTLEDGER_DATA`. The database is an empty file under `tmp_path`.
"""

from __future__ import annotations

from pathlib import Path

from certledger.queryschema import (
    ANSWER_SCHEMA,
    COVER_SCHEMA,
    FORBIDDEN_PHRASES,
    INDEX_SCHEMA,
    connect,
    forbidden_strings,
)


def test_string_values_are_scanned_and_the_absence_flag_stays_false(tmp_path: Path) -> None:
    path = tmp_path / "index.sqlite"
    connection = connect(path)
    tables = {
        row["name"]
        for row in connection.execute("SELECT name FROM sqlite_master WHERE type = 'table'")
    }
    assert {"meta", "leaves", "names"} <= tables
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(leaves)")}
    assert {
        "log_slug",
        "leaf_index",
        "identity",
        "entry_type",
        "issuer",
        "issuer_authenticated",
        "subject_spki",
        "serial",
        "subject_cn",
        "timestamp_ms",
        "not_before_ms",
    } <= columns
    connection.close()

    answer = {
        "schema": ANSWER_SCHEMA,
        "may_claim_absent": False,
        "grade": "none-seen-partial",
        "coverage": {"schema": COVER_SCHEMA, "state": "partial", "complete": False},
        "note": "stored prefix only",
    }
    assert INDEX_SCHEMA == "certledger.query-index/1"
    assert forbidden_strings(answer) == []
    assert "absent" in FORBIDDEN_PHRASES
    smuggled = {**answer, "note": "this certificate is absent from the log"}
    assert "absent" in forbidden_strings(smuggled)
    assert forbidden_strings({"may_claim_absent": False}) == []
