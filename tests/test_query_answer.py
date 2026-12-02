"""`cl.query-answer`: grades are derived, and an empty stored prefix is not an absence.

The database is a sqlite file under `tmp_path`. Nothing here reads `CERTLEDGER_DATA`.
Rows are inserted with parameterised SQL. The index builder is not involved.
"""

from __future__ import annotations

import copy
import json
import sqlite3
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from pathlib import Path
from typing import Any, cast

from certledger.queryanswer import (
    HIT_KEYS,
    answer_identity,
    answer_issuer,
    answer_logs,
    answer_name,
    answer_serial,
    answer_subject,
    validate,
)
from certledger.queryschema import COVER_SCHEMA, HIT_CAP, connect, forbidden_strings

IDENTITY = bytes(range(32))
OTHER = bytes(range(32, 64))
ISSUER = b"\x11" * 32
SUBJECT = b"\x22" * 32


@contextmanager
def _database(tmp_path: Path) -> Iterator[sqlite3.Connection]:
    connection = connect(tmp_path / "index.sqlite")
    try:
        yield connection
    finally:
        connection.close()


def _coverage(
    *,
    state: str = "partial",
    may_claim_absent: bool = False,
    complete: bool = False,
    stored_through: int = 4,
    tree_size: int | None = 20,
    log_slug: str = "example-log",
) -> dict[str, Any]:
    return {
        "schema": COVER_SCHEMA,
        "state": state,
        "may_claim_absent": may_claim_absent,
        "logs": [
            {
                "log_slug": log_slug,
                "kind": "entries",
                "stored_through": stored_through,
                "tree_size": tree_size,
                "complete": complete,
            }
        ],
    }


def _insert(
    connection: sqlite3.Connection,
    *,
    log_slug: str = "example-log",
    leaf_index: int,
    identity: bytes = IDENTITY,
    entry_type: str = "x509",
    issuer: bytes | None = ISSUER,
    issuer_authenticated: int = 0,
    subject_spki: bytes | None = SUBJECT,
    serial: str | None = "0a",
    names: tuple[str, ...] = (),
) -> None:
    connection.execute(
        """
        INSERT INTO leaves (
            log_slug, leaf_index, identity, entry_type, issuer,
            issuer_authenticated, subject_spki, serial
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            log_slug,
            leaf_index,
            identity,
            entry_type,
            issuer,
            issuer_authenticated,
            subject_spki,
            serial,
        ),
    )
    connection.executemany(
        "INSERT INTO names (name, log_slug, leaf_index) VALUES (?, ?, ?)",
        [(name, log_slug, leaf_index) for name in names],
    )


def test_an_empty_answer_over_a_stored_prefix_is_none_seen_partial(tmp_path: Path) -> None:
    coverage = _coverage(state="partial", may_claim_absent=True, complete=True, stored_through=4)
    with _database(tmp_path) as connection:
        _insert(connection, leaf_index=0, identity=OTHER)
        document = answer_identity(connection, IDENTITY, coverage)
    assert document["grade"] == "none-seen-partial"
    assert document["may_claim_absent"] is False
    assert document["hit_count"] == 0
    assert document["hits"] == []
    assert document["query"] == {"kind": "identity", "value": IDENTITY.hex()}
    assert document["coverage"]["may_claim_absent"] is False
    assert document["coverage"]["logs"][0]["complete"] is False
    assert coverage["may_claim_absent"] is True
    assert coverage["logs"][0]["complete"] is True
    assert document["coverage"]["logs"][0] is not coverage["logs"][0]
    assert forbidden_strings(document) == []
    assert validate(document) == []


def test_a_hit_is_observed_and_carries_the_name(tmp_path: Path) -> None:
    coverage = _coverage(state="not-walked", stored_through=0)
    with _database(tmp_path) as connection:
        _insert(
            connection,
            leaf_index=3,
            names=("www.example.com", "other.example.com"),
            issuer_authenticated=1,
        )
        document = answer_name(connection, "WWW.Example.COM", coverage)
    assert document["grade"] == "observed"
    assert document["query"] == {"kind": "name", "value": "www.example.com"}
    assert document["hit_count"] == 1
    hit = document["hits"][0]
    assert list(hit) == list(HIT_KEYS)
    assert hit["names"] == ["other.example.com", "www.example.com"]
    assert hit["match"] == "exact"
    assert hit["identity"] == IDENTITY.hex()
    assert hit["issuer"] == ISSUER.hex()
    assert hit["issuer_authenticated"] is True
    assert hit["subject_spki_sha256"] == SUBJECT.hex()
    assert hit["serial"] == "0a"
    assert hit["entry_type"] == "x509"
    assert forbidden_strings(document) == []
    assert validate(document) == []


def test_an_unwalked_prefix_with_no_hits_is_not_in_stored_prefix(tmp_path: Path) -> None:
    coverage = _coverage(state="not-walked", stored_through=0, tree_size=None)
    with _database(tmp_path) as connection:
        document = answer_issuer(connection, ISSUER, coverage)
    assert document["grade"] == "not-in-stored-prefix"
    assert document["hits"] == []
    assert document["hit_count"] == 0
    assert document["may_claim_absent"] is False
    assert validate(document) == []


def test_a_name_with_a_space_is_refused(tmp_path: Path) -> None:
    coverage = _coverage(complete=True, may_claim_absent=True)
    with _database(tmp_path) as connection:
        _insert(connection, leaf_index=1, names=("bad host",))
        document = answer_name(connection, "bad host", coverage)
    assert document["grade"] == "refused"
    assert document["query"] == {"kind": "name", "value": "bad host"}
    assert document["hits"] == []
    assert document["hit_count"] == 0
    assert document["coverage"]["logs"][0]["complete"] is False
    assert document["coverage"]["may_claim_absent"] is False
    assert forbidden_strings(document) == []
    assert validate(document) == []


def test_validate_rejects_a_note_that_says_not_issued(tmp_path: Path) -> None:
    with _database(tmp_path) as connection:
        document = answer_identity(connection, IDENTITY, _coverage())
    smuggled = copy.deepcopy(document)
    smuggled["note"] = "not issued"
    problems = validate(smuggled)
    assert any("not issued" in problem for problem in problems)


def test_a_wildcard_parent_matches_as_wildcard(tmp_path: Path) -> None:
    coverage = _coverage()
    with _database(tmp_path) as connection:
        _insert(connection, leaf_index=1, identity=b"\x31" * 32, names=("*.example.com",))
        _insert(
            connection,
            leaf_index=2,
            identity=b"\x32" * 32,
            names=("*.example.com", "www.example.com"),
        )
        _insert(connection, leaf_index=3, identity=b"\x33" * 32, names=("*.com",))
        document = answer_name(connection, "www.example.com", coverage)
        parent_only = answer_name(connection, "example.com", coverage)
    assert document["grade"] == "observed"
    assert [(hit["leaf_index"], hit["match"]) for hit in document["hits"]] == [
        (1, "wildcard"),
        (2, "exact"),
    ]
    assert document["hits"][0]["names"] == ["*.example.com"]
    assert document["hits"][1]["names"] == ["*.example.com", "www.example.com"]
    assert all(hit["leaf_index"] != 3 for hit in document["hits"])
    # `*.example.com` is one label and does not cover `example.com`. `*.com` does.
    assert [(hit["leaf_index"], hit["match"]) for hit in parent_only["hits"]] == [
        (3, "wildcard"),
    ]
    assert validate(document) == []
    assert validate(parent_only) == []


def test_each_wildcard_parent_is_searched(tmp_path: Path, monkeypatch: Any) -> None:
    def parents(host: str) -> tuple[str, ...]:
        if host == "www.example.com":
            return ("*.example.com", "*.com")
        return ()

    monkeypatch.setattr("certledger.queryanswer.wildcard_parents", parents)
    with _database(tmp_path) as connection:
        _insert(connection, leaf_index=1, identity=b"\x41" * 32, names=("*.example.com",))
        _insert(connection, leaf_index=2, identity=b"\x42" * 32, names=("*.com",))
        _insert(
            connection,
            leaf_index=3,
            identity=b"\x43" * 32,
            names=("www.example.com", "*.com"),
        )
        document = answer_name(connection, "www.example.com", _coverage())
    assert [(hit["leaf_index"], hit["match"]) for hit in document["hits"]] == [
        (1, "wildcard"),
        (2, "wildcard"),
        (3, "exact"),
    ]
    assert validate(document) == []


def test_issuer_subject_and_serial_read_their_own_columns(tmp_path: Path) -> None:
    coverage = _coverage()
    with _database(tmp_path) as connection:
        _insert(
            connection,
            leaf_index=1,
            identity=b"\x51" * 32,
            issuer=ISSUER,
            subject_spki=None,
            serial="0a",
            issuer_authenticated=0,
        )
        _insert(
            connection,
            leaf_index=2,
            identity=b"\x52" * 32,
            issuer=None,
            subject_spki=SUBJECT,
            serial=None,
        )
        by_issuer = answer_issuer(connection, ISSUER, coverage)
        by_subject = answer_subject(connection, SUBJECT, coverage)
        by_serial = answer_serial(connection, "0X0A", coverage)
        refused = answer_serial(connection, "zz", coverage)
        empty = answer_serial(connection, "0x", coverage)
    assert by_issuer["grade"] == "observed"
    assert [hit["leaf_index"] for hit in by_issuer["hits"]] == [1]
    assert by_issuer["hits"][0]["match"] == "exact"
    assert by_issuer["hits"][0]["issuer_authenticated"] is False
    assert by_issuer["hits"][0]["subject_spki_sha256"] is None
    assert by_issuer["query"]["value"] == ISSUER.hex()
    assert by_subject["grade"] == "observed"
    assert [hit["leaf_index"] for hit in by_subject["hits"]] == [2]
    assert by_subject["hits"][0]["issuer"] is None
    assert by_subject["hits"][0]["serial"] is None
    assert by_serial["grade"] == "observed"
    assert by_serial["query"] == {"kind": "serial", "value": "0a"}
    assert [hit["leaf_index"] for hit in by_serial["hits"]] == [1]
    assert refused["grade"] == "refused"
    assert refused["query"] == {"kind": "serial", "value": "zz"}
    assert refused["hits"] == []
    assert empty["grade"] == "refused"
    assert empty["query"]["value"] == ""
    for document in (by_issuer, by_subject, by_serial, refused, empty):
        assert forbidden_strings(document) == []
        assert validate(document) == []


def test_a_short_digest_is_refused_and_keeps_bytes_hex(tmp_path: Path) -> None:
    short = b"\xff\x00"
    with _database(tmp_path) as connection:
        _insert(connection, leaf_index=1)
        identity = answer_identity(connection, short, _coverage())
        issuer = answer_issuer(connection, b"\x01" * 31, _coverage())
        subject = answer_subject(connection, b"\x02" * 33, _coverage())
    assert identity["grade"] == "refused"
    assert identity["query"]["value"] == short.hex()
    assert identity["hits"] == []
    assert issuer["grade"] == "refused"
    assert issuer["query"]["value"] == (b"\x01" * 31).hex()
    assert subject["grade"] == "refused"
    assert subject["query"]["value"] == (b"\x02" * 33).hex()
    for document in (identity, issuer, subject):
        assert validate(document) == []


def test_hits_are_ordered_and_capped(tmp_path: Path) -> None:
    with _database(tmp_path) as connection:
        _insert(connection, log_slug="m", leaf_index=1, identity=IDENTITY)
        _insert(connection, log_slug="a", leaf_index=9, identity=IDENTITY)
        _insert(connection, log_slug="a", leaf_index=2, identity=IDENTITY)
        ordered = answer_identity(connection, IDENTITY, _coverage())
        for index in range(HIT_CAP + 1):
            _insert(
                connection,
                log_slug="cap",
                leaf_index=index,
                identity=OTHER,
                issuer=None,
                subject_spki=None,
                serial=None,
            )
        capped = answer_identity(connection, OTHER, _coverage())
    assert [(hit["log_slug"], hit["leaf_index"]) for hit in ordered["hits"]] == [
        ("a", 2),
        ("a", 9),
        ("m", 1),
    ]
    assert ordered["truncated"] is False
    assert capped["hit_count"] == HIT_CAP + 1
    assert len(capped["hits"]) == HIT_CAP
    assert capped["truncated"] is True
    assert capped["hits"][0]["leaf_index"] == 0
    assert capped["hits"][-1]["leaf_index"] == HIT_CAP - 1
    assert capped["grade"] == "observed"
    assert validate(ordered) == []
    assert validate(capped) == []


def test_logs_count_coverage_rows_and_do_not_read_leaves(tmp_path: Path) -> None:
    walked = _coverage(state="not-walked", stored_through=3)
    idle = _coverage(state="partial", stored_through=0)
    empty = {
        "schema": COVER_SCHEMA,
        "state": "partial",
        "may_claim_absent": True,
        "logs": [],
    }
    both = {
        "schema": COVER_SCHEMA,
        "state": "partial",
        "may_claim_absent": False,
        "logs": [
            {
                "log_slug": "one",
                "kind": "entries",
                "stored_through": 0,
                "tree_size": None,
                "complete": True,
            },
            {
                "log_slug": "two",
                "kind": "tiles",
                "stored_through": 8,
                "tree_size": 80,
                "complete": True,
            },
        ],
    }
    with _database(tmp_path) as connection:
        _insert(connection, leaf_index=1)
    # `answer_logs` has no connection argument, so the leaf above is not an input.
    observed = answer_logs(walked)
    quiet = answer_logs(idle)
    none = answer_logs(empty)
    mixed = answer_logs(both)
    assert observed["query"] == {"kind": "logs", "value": ""}
    assert observed["hits"] == []
    assert observed["hit_count"] == 1
    assert observed["truncated"] is False
    assert observed["grade"] == "observed"
    assert quiet["grade"] == "not-in-stored-prefix"
    assert quiet["hit_count"] == 1
    assert none["grade"] == "not-in-stored-prefix"
    assert none["hit_count"] == 0
    assert none["coverage"]["may_claim_absent"] is False
    assert mixed["grade"] == "observed"
    assert mixed["hit_count"] == 2
    assert mixed["hits"] == []
    assert all(row["complete"] is False for row in mixed["coverage"]["logs"])
    assert cast(list[dict[str, Any]], both["logs"])[0]["complete"] is True
    for document in (observed, quiet, none, mixed):
        assert validate(document) == []


def test_validate_rejects_a_truncated_flag_that_disagrees_with_the_cap(tmp_path: Path) -> None:
    with _database(tmp_path) as connection:
        document = answer_identity(connection, IDENTITY, _coverage())
    flipped = copy.deepcopy(document)
    flipped["truncated"] = True
    assert validate(flipped)
    short = copy.deepcopy(document)
    short["hit_count"] = 1
    assert validate(short)
    missing = copy.deepcopy(document)
    del missing["coverage"]
    assert any("coverage" in problem for problem in validate(missing))
    claimed = copy.deepcopy(document)
    claimed["may_claim_absent"] = True
    assert validate(claimed)
    claimed_cover = copy.deepcopy(document)
    claimed_cover["coverage"]["may_claim_absent"] = True
    assert validate(claimed_cover)
    complete = copy.deepcopy(document)
    complete["coverage"]["logs"][0]["complete"] = True
    assert any("complete" in problem for problem in validate(complete))
    wrong_schema = copy.deepcopy(document)
    wrong_schema["schema"] = "certledger.query-answer/0"
    assert validate(wrong_schema)
    bad_grade = copy.deepcopy(document)
    bad_grade["grade"] = "nope"
    assert validate(bad_grade)


def test_validate_rejects_a_hit_missing_a_required_key(tmp_path: Path) -> None:
    with _database(tmp_path) as connection:
        _insert(connection, leaf_index=4, names=("www.example.com",))
        document = answer_name(connection, "www.example.com", _coverage())
    broken = copy.deepcopy(document)
    del broken["hits"][0]["names"]
    problems = validate(broken)
    assert any("names" in problem for problem in problems)
    wild = copy.deepcopy(document)
    wild["hits"][0]["match"] = "wildcard"
    assert validate(wild) == []
    identity = copy.deepcopy(document)
    identity["query"] = {"kind": "identity", "value": IDENTITY.hex()}
    identity["hits"][0]["match"] = "wildcard"
    assert any("wildcard" in problem for problem in validate(identity))


def test_a_partial_prefix_with_nothing_stored_is_still_none_seen_partial(tmp_path: Path) -> None:
    coverage = _coverage(state="partial", stored_through=0)
    with _database(tmp_path) as connection:
        document = answer_subject(connection, SUBJECT, coverage)
    assert document["grade"] == "none-seen-partial"
    assert validate(document) == []


def test_the_example_in_the_schema_document_validates() -> None:
    text = (Path(__file__).parent.parent / "docs" / "query-answer-1.md").read_text(encoding="utf-8")
    example = text.split("```json\n", 1)[1].split("\n```", 1)[0]
    document = json.loads(example)
    assert validate(document) == []
    assert document["may_claim_absent"] is False
    assert forbidden_strings(document) == []


def test_answer_keys_are_exactly_the_documented_set() -> None:
    document = answer_logs(_coverage())
    assert set(document) == {
        "schema",
        "query",
        "hits",
        "hit_count",
        "offset",
        "truncated",
        "coverage",
        "grade",
        "may_claim_absent",
        "limits",
    }
    assert isinstance(document["coverage"], Mapping)
