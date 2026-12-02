"""On-disk contract for the local reader (`cl.query-schema`).

`certledger.query-index/1` is a sqlite file of pointers into stored leaves. It does not
hold certificate bytes. Answers built on top of it are `certledger.query-answer/1`.
Coverage beside those answers is `certledger.query-cover/1`.

`may_claim_absent` is false in every answer this package can produce. One stored prefix
is one path, and trust model I5 withholds absence until `cl.multi-path` lands. The field
name is the control. String values are scanned separately so a sentence cannot smuggle
the claim in beside a false flag.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from pathlib import Path

INDEX_SCHEMA = "certledger.query-index/1"
ANSWER_SCHEMA = "certledger.query-answer/1"
COVER_SCHEMA = "certledger.query-cover/1"

HIT_CAP = 200

# Matched against string *values* only. The key `may_claim_absent` is the control.
FORBIDDEN_PHRASES = (
    "absent",
    "not issued",
    "not in the log",
    "not found",
    "all certificates",
)

GRADES = frozenset({"observed", "none-seen-partial", "not-in-stored-prefix", "refused"})

DDL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS leaves (
    log_slug TEXT NOT NULL,
    leaf_index INTEGER NOT NULL,
    identity BLOB NOT NULL,
    entry_type TEXT NOT NULL,
    issuer BLOB,
    issuer_authenticated INTEGER NOT NULL,
    subject_spki BLOB,
    serial TEXT,
    subject_cn TEXT,
    timestamp_ms INTEGER,
    not_before_ms INTEGER,
    PRIMARY KEY (log_slug, leaf_index)
);
CREATE INDEX IF NOT EXISTS leaves_by_identity ON leaves(identity);
CREATE INDEX IF NOT EXISTS leaves_by_issuer ON leaves(issuer);
CREATE INDEX IF NOT EXISTS leaves_by_subject ON leaves(subject_spki);
CREATE INDEX IF NOT EXISTS leaves_by_serial ON leaves(serial);
CREATE TABLE IF NOT EXISTS names (
    name TEXT NOT NULL,
    log_slug TEXT NOT NULL,
    leaf_index INTEGER NOT NULL,
    PRIMARY KEY (name, log_slug, leaf_index)
);
CREATE INDEX IF NOT EXISTS names_by_leaf ON names(log_slug, leaf_index);
CREATE TABLE IF NOT EXISTS usage_flags (
    flag TEXT NOT NULL,
    log_slug TEXT NOT NULL,
    leaf_index INTEGER NOT NULL,
    PRIMARY KEY (flag, log_slug, leaf_index)
);
"""

__all__ = [
    "ANSWER_SCHEMA",
    "COVER_SCHEMA",
    "DDL",
    "FORBIDDEN_PHRASES",
    "GRADES",
    "HIT_CAP",
    "INDEX_SCHEMA",
    "connect",
    "forbidden_strings",
]


def connect(path: Path) -> sqlite3.Connection:
    """Open `path`, creating parent directories and the index tables."""
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute("PRAGMA foreign_keys = ON")
    connection.executescript(DDL)
    _ensure_subject_cn(connection)
    _ensure_leaf_times(connection)
    return connection


def _ensure_subject_cn(connection: sqlite3.Connection) -> None:
    """Add the subject common-name column to an index built before it existed."""
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(leaves)")}
    if "subject_cn" not in columns:
        connection.execute("ALTER TABLE leaves ADD COLUMN subject_cn TEXT")


def _ensure_leaf_times(connection: sqlite3.Connection) -> None:
    """Add the log timestamp and notBefore to an index built before they existed.

    Both are milliseconds since 1970-01-01. An old row stays null until the index is rebuilt.
    """
    columns = {row["name"] for row in connection.execute("PRAGMA table_info(leaves)")}
    if "timestamp_ms" not in columns:
        connection.execute("ALTER TABLE leaves ADD COLUMN timestamp_ms INTEGER")
    if "not_before_ms" not in columns:
        connection.execute("ALTER TABLE leaves ADD COLUMN not_before_ms INTEGER")


def forbidden_strings(value: object) -> list[str]:
    """Phrases from `FORBIDDEN_PHRASES` that appear in string values of `value`.

    Mapping keys are not scanned. `may_claim_absent` may name the control; a string
    value may not carry the claim.
    """
    found: list[str] = []
    _walk(value, found)
    return found


def _walk(value: object, found: list[str]) -> None:
    if isinstance(value, str):
        folded = value.casefold()
        for phrase in FORBIDDEN_PHRASES:
            if phrase in folded and phrase not in found:
                found.append(phrase)
        return
    if isinstance(value, Mapping):
        for item in value.values():
            _walk(item, found)
        return
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        for item in value:
            _walk(item, found)
