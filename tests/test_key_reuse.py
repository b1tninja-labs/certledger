"""Key reuse is two certificates on one subject public key, not one certificate in two logs."""

from __future__ import annotations

import http.client
import json
import sqlite3
from pathlib import Path

from certledger.keyreuse import summarize, validate
from certledger.queryschema import connect
from certledger.queryserve import listening

_COVERAGE = {"schema": "certledger.query-cover/1", "may_claim_absent": False}


def test_reuse_is_two_identities_and_an_eight_byte_collision_is_not(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    connection = connect(index)
    try:
        shared = bytes(range(32))
        _leaf(connection, shared, b"\x01" * 32, "log-a", 1, "aa")
        _leaf(connection, shared, b"\x02" * 32, "log-a", 2, "bb")
        copied = bytes(range(32, 64))
        _leaf(connection, copied, b"\x03" * 32, "log-a", 3, "cc")
        _leaf(connection, copied, b"\x03" * 32, "log-b", 3, "cc")
        prefix = b"\xab" * 8
        _leaf(connection, prefix + b"\x01" * 24, b"\x04" * 32, "log-a", 4, "dd")
        _leaf(connection, prefix + b"\x02" * 24, b"\x05" * 32, "log-a", 5, "ee")
        connection.commit()
        document = summarize(connection)
    finally:
        connection.close()

    assert validate(document) == []
    assert document["may_claim_absent"] is False
    assert document["distinct_keys"] == 4
    assert document["reused_keys"] == 1
    assert document["reused_identities"] == 2
    assert document["same_certificate_in_several_logs"] == 1
    assert document["prefix_collisions"] == 1
    assert document["keys"] == [
        {
            "prefix": shared[:8].hex(),
            "subject_spki_sha256": shared.hex(),
            "identities": 2,
            "leaves": 2,
            "logs": 1,
            "unshared_names": 0,
            "shared_names": 0,
            "names": [],
        }
    ]
    assert document["different_names"] == 0
    assert document["collisions"] == [{"prefix": prefix.hex(), "keys": 2}]

    with listening(index, _COVERAGE) as (_host, port):
        status, body = _get(port, "/keys")
    assert status == 200
    assert body["reused_keys"] == 1
    assert validate(body) == []


def test_different_dns_names_sort_ahead_of_a_repeated_name(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    connection = connect(index)
    try:
        changed = bytes(range(32))
        steady = bytes(range(32, 64))
        _leaf(connection, changed, b"\x01" * 32, "log-a", 1, "aa")
        _leaf(connection, changed, b"\x02" * 32, "log-a", 2, "bb")
        _leaf(connection, steady, b"\x03" * 32, "log-a", 3, "cc")
        _leaf(connection, steady, b"\x04" * 32, "log-a", 4, "dd")
        _name(connection, "a.example", "log-a", 1)
        _name(connection, "b.example", "log-a", 2)
        _name(connection, "c.example", "log-a", 3)
        _name(connection, "c.example", "log-a", 4)
        connection.commit()
        document = summarize(connection)
    finally:
        connection.close()
    assert document["different_names"] == 1
    assert document["keys"][0]["subject_spki_sha256"] == changed.hex()
    assert document["keys"][0]["unshared_names"] == 2
    assert document["keys"][0]["names"] == ["a.example", "b.example"]
    assert document["keys"][1]["unshared_names"] == 0
    assert document["keys"][1]["shared_names"] == 1
    assert validate(document) == []


def _name(connection: sqlite3.Connection, name: str, slug: str, index: int) -> None:
    connection.execute(
        "INSERT INTO names (name, log_slug, leaf_index) VALUES (?, ?, ?)",
        (name, slug, index),
    )


def _leaf(
    connection: sqlite3.Connection,
    spki: bytes,
    identity: bytes,
    slug: str,
    index: int,
    serial: str,
) -> None:
    connection.execute(
        "INSERT INTO leaves ("
        "log_slug, leaf_index, identity, entry_type, issuer, "
        "issuer_authenticated, subject_spki, serial"
        ") VALUES (?, ?, ?, 'x509', NULL, 0, ?, ?)",
        (slug, index, identity, spki, serial),
    )


def _get(port: int, path: str) -> tuple[int, dict[str, object]]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        payload = response.read()
        status = response.status
    finally:
        client.close()
    parsed = json.loads(payload.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed
