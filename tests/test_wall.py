"""Poor issuance is a short serial, a repeated serial, or one key at two issuers."""

from __future__ import annotations

import sqlite3
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from certledger.queryschema import connect
from certledger.wall import summarize, validate

_WIDE = "1" + ("0" * 16)
_BITS_64 = format(1 << 63, "x")
_BITS_63 = format((1 << 63) - 1, "x")


def test_ff_is_short_and_a_64_bit_serial_is_not(tmp_path: Path) -> None:
    assert int("ff", 16).bit_length() == 8
    assert int(_BITS_63, 16).bit_length() == 63
    assert int(_BITS_64, 16).bit_length() == 64
    assert int(_WIDE, 16).bit_length() == 65
    issuer = b"\xab" * 32
    document = _summarize(
        tmp_path,
        [
            ("log-a", 1, b"\x01" * 32, issuer, "ff", None),
            ("log-a", 2, b"\x02" * 32, issuer, _BITS_64, None),
            ("log-a", 3, b"\x03" * 32, issuer, _WIDE, None),
            ("log-a", 4, b"\x04" * 32, issuer, _BITS_63, None),
            ("log-a", 5, b"\x05" * 32, issuer, "0", None),
            ("log-a", 6, b"\x06" * 32, None, "b", None),
        ],
    )
    assert validate(document) == []
    assert document["schema"] == "certledger.wall/1"
    assert document["may_claim_absent"] is False
    assert document["limits"] == ["stored prefix only", "single path"]
    rule = _rule(document, "short-serial")
    assert rule["count"] == 3
    assert rule["truncated"] is False
    assert rule["groups"] == [
        {"issuer": "", "bit_length": 4, "certificates": 1},
        {"issuer": issuer.hex(), "bit_length": 8, "certificates": 1},
        {"issuer": issuer.hex(), "bit_length": 63, "certificates": 1},
    ]
    assert rule["hits"] == [
        {
            "log_slug": "log-a",
            "leaf_index": 6,
            "serial": "b",
            "bit_length": 4,
            "issuer": "",
        },
        {
            "log_slug": "log-a",
            "leaf_index": 1,
            "serial": "ff",
            "bit_length": 8,
            "issuer": issuer.hex(),
        },
        {
            "log_slug": "log-a",
            "leaf_index": 4,
            "serial": _BITS_63,
            "bit_length": 63,
            "issuer": issuer.hex(),
        },
    ]


def test_the_same_identity_in_two_logs_counts_once(tmp_path: Path) -> None:
    issuer = b"\x11" * 32
    other = b"\x22" * 32
    copied = b"\x04" * 32
    document = _summarize(
        tmp_path,
        [
            ("log-a", 1, b"\x01" * 32, issuer, "ff", None),
            ("log-a", 2, b"\x02" * 32, other, "ff", None),
            ("log-a", 4, copied, issuer, "ff", None),
            ("log-b", 9, copied, issuer, "ff", None),
        ],
    )
    rule = _rule(document, "short-serial")
    assert rule["count"] == 3
    assert rule["groups"] == [
        {"issuer": issuer.hex(), "bit_length": 8, "certificates": 2},
        {"issuer": other.hex(), "bit_length": 8, "certificates": 1},
    ]
    assert [(hit["log_slug"], hit["leaf_index"]) for hit in rule["hits"]] == [
        ("log-a", 1),
        ("log-a", 2),
        ("log-a", 4),
    ]


def test_one_serial_on_two_identities_is_repeated(tmp_path: Path) -> None:
    issuer = b"\x21" * 32
    other = b"\x22" * 32
    document = _summarize(
        tmp_path,
        [
            ("log-a", 1, b"\x01" * 32, issuer, _BITS_64, None),
            ("log-a", 2, b"\x02" * 32, issuer, _BITS_64, None),
            ("log-b", 1, b"\x01" * 32, issuer, _BITS_64, None),
            ("log-a", 3, b"\x03" * 32, other, _BITS_64, None),
            ("log-a", 4, b"\x04" * 32, issuer, _WIDE, None),
        ],
    )
    assert _rule(document, "short-serial")["count"] == 0
    rule = _rule(document, "repeated-serial")
    assert rule["count"] == 1
    assert rule["truncated"] is False
    assert rule["hits"] == [
        {
            "issuer": issuer.hex(),
            "serial": _BITS_64,
            "identities": 2,
            "leaves": [
                {"log_slug": "log-a", "leaf_index": 1},
                {"log_slug": "log-a", "leaf_index": 2},
                {"log_slug": "log-b", "leaf_index": 1},
            ],
        }
    ]


def test_repeated_serial_leaves_cap_at_eight(tmp_path: Path) -> None:
    issuer = b"\x31" * 32
    rows = [
        ("log-a", number, bytes([number + 1]) * 32, issuer, "abcde", None) for number in range(9)
    ]
    document = _summarize(tmp_path, rows)
    rule = _rule(document, "repeated-serial")
    assert rule["count"] == 1
    assert rule["hits"][0]["identities"] == 9
    leaves = rule["hits"][0]["leaves"]
    assert len(leaves) == 8
    assert leaves[0] == {"log_slug": "log-a", "leaf_index": 0}
    assert validate(document) == []


def test_one_key_at_two_issuers_needs_two_identities(tmp_path: Path) -> None:
    shared = bytes(range(32))
    renewed = bytes(range(32, 64))
    copied = bytes(range(64, 96))
    short = b"\x03" * 31
    issuer_a = b"\xaa" * 32
    issuer_b = b"\xbb" * 32
    document = _summarize(
        tmp_path,
        [
            ("log-a", 1, b"\x01" * 32, issuer_a, _BITS_64, shared),
            ("log-a", 2, b"\x02" * 32, issuer_b, _WIDE, shared),
            ("log-b", 1, b"\x01" * 32, issuer_a, _BITS_64, shared),
            ("log-a", 3, b"\x03" * 32, issuer_a, format((1 << 63) + 3, "x"), renewed),
            ("log-a", 4, b"\x04" * 32, issuer_a, format((1 << 63) + 4, "x"), renewed),
            ("log-a", 5, b"\x05" * 32, issuer_a, format((1 << 63) + 5, "x"), copied),
            ("log-b", 5, b"\x05" * 32, issuer_b, format((1 << 63) + 5, "x"), copied),
            ("log-a", 6, b"\x06" * 32, issuer_a, format((1 << 63) + 6, "x"), short),
            ("log-a", 7, b"\x07" * 32, issuer_b, format((1 << 63) + 7, "x"), short),
        ],
    )
    rule = _rule(document, "key-many-issuers")
    assert rule["count"] == 1
    assert rule["hits"] == [
        {
            "subject_spki_sha256": shared.hex(),
            "issuers": 2,
            "identities": 2,
            "leaves": 3,
        }
    ]
    assert len(rule["hits"][0]["subject_spki_sha256"]) == 64
    assert _rule(document, "repeated-serial")["count"] == 0
    assert _rule(document, "short-serial")["count"] == 0


def test_short_serial_groups_cap_at_twenty(tmp_path: Path) -> None:
    rows = [
        ("log-a", number, bytes([number + 1]) + bytes(31), bytes([number + 1]), "ff", None)
        for number in range(21)
    ]
    document = _summarize(tmp_path, rows)
    rule = _rule(document, "short-serial")
    assert rule["count"] == 21
    assert rule["truncated"] is True
    groups = rule["groups"]
    assert len(groups) == 20
    assert len(rule["hits"]) == 20
    issuers = [group["issuer"] for group in groups]
    assert issuers == sorted(issuers)
    assert bytes([21]).hex() not in issuers


def test_empty_index_has_three_rules_and_validate_rejects_a_bad_document(tmp_path: Path) -> None:
    document = _summarize(tmp_path, [])
    assert validate(document) == []
    assert [rule["id"] for rule in document["rules"]] == [
        "short-serial",
        "repeated-serial",
        "key-many-issuers",
    ]
    assert [rule["title"] for rule in document["rules"]] == [
        "Serial shorter than 64 bits",
        "One serial on two certificates from one issuer",
        "One subject public key at two issuers",
    ]
    assert all(rule["count"] == 0 and rule["hits"] == [] for rule in document["rules"])
    flagged = dict(document)
    flagged["may_claim_absent"] = True
    assert "the flag stays false" in validate(flagged)
    limited = dict(document)
    limited["limits"] = ["stored prefix only"]
    assert validate(limited)
    unnamed = dict(document)
    unnamed["rules"] = []
    assert "rules holds short-serial, repeated-serial and key-many-issuers" in validate(unnamed)
    poisoned = dict(document)
    poisoned["note"] = "not found"
    assert "a string value contains a forbidden phrase" in validate(poisoned)


def _summarize(
    tmp_path: Path,
    rows: Sequence[tuple[str, int, bytes, bytes | None, str | None, bytes | None]],
) -> dict[str, Any]:
    connection = connect(tmp_path / "index.sqlite")
    try:
        for slug, index, identity, issuer, serial, spki in rows:
            _leaf(connection, slug, index, identity, issuer, serial=serial, spki=spki)
        connection.commit()
        return summarize(connection)
    finally:
        connection.close()


def _rule(document: dict[str, Any], rule_id: str) -> dict[str, Any]:
    found = [rule for rule in document["rules"] if rule["id"] == rule_id]
    assert len(found) == 1
    rule = found[0]
    assert isinstance(rule, dict)
    return rule


def _leaf(
    connection: sqlite3.Connection,
    slug: str,
    index: int,
    identity: bytes,
    issuer: bytes | None,
    *,
    serial: str | None,
    spki: bytes | None,
) -> None:
    connection.execute(
        "INSERT INTO leaves ("
        "log_slug, leaf_index, identity, entry_type, issuer, "
        "issuer_authenticated, subject_spki, serial"
        ") VALUES (?, ?, ?, 'x509', ?, 0, ?, ?)",
        (slug, index, identity, issuer, spki, serial),
    )
