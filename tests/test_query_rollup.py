"""`cl.query-aggregate`: counts over a stored prefix, served on the loopback reader.

Shards are built under `tmp_path`. Nothing here reads `CERTLEDGER_DATA` or fetches.
"""

from __future__ import annotations

import datetime
import http.client
import json
import struct
from pathlib import Path

import pytest
from conftest import make_ca, make_leaf
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from test_attribution import _der, make_intermediate, x509_entry

from certledger.errors import CertLedgerError
from certledger.querycover import coverage_from_cursors
from certledger.queryrollup import read_rollup, rollup, validate, write_rollup
from certledger.queryserve import listening

_LOG_ID = bytes(range(32))
_ORIGIN = "https://ct.example.test/2026h1"


def test_a_root_and_an_intermediate_are_counted_apart(tmp_path: Path) -> None:
    root_key, root = make_ca()
    mid_key, mid = make_intermediate(root_key, root, "Mid CA")
    broad = _named_leaf(root_key, root)
    _mid_leaf_key, narrow = make_leaf(mid_key, mid, "mid.example.org")
    slug = tmp_path / "example-log"
    _cursor(slug, next_index=2, tree_size=9)
    records = [
        x509_entry(_der(broad), [_der(root)]),
        x509_entry(_der(narrow), [_der(mid), _der(root)]),
    ]
    framed = b"".join(_pack(index, leaf, extra) for index, (leaf, extra) in enumerate(records))
    (slug / "shard-000000.cle1").write_bytes(framed)

    document = rollup([slug])

    assert document["grade"] == "observed"
    assert document["may_claim_absent"] is False
    assert document["leaves"] == 2
    assert document["coverage"]["state"] == "partial"
    assert document["coverage"]["may_claim_absent"] is False
    assert document["coverage"]["logs"][0]["complete"] is False
    assert validate(document) == []
    roles = {row["role"]: row for row in document["by_issuer_role"]["rows"]}
    assert roles["root"]["leaves"] == 1
    assert roles["intermediate"]["leaves"] == 1
    assert roles["precert-signer"]["leaves"] == 0
    issuers = {row["role"]: row for row in document["by_issuer"]["rows"]}
    assert issuers["root"]["leaves"] == 1
    assert issuers["root"]["chain_asserted_leaves"] == 1
    assert issuers["root"]["authenticated_leaves"] == 0
    assert "certledger test CA" in issuers["root"]["name"]
    assert issuers["intermediate"]["leaves"] == 1
    assert "Mid CA" in issuers["intermediate"]["name"]
    tlds = {row["tld"]: row["leaves"] for row in document["by_tld"]["rows"]}
    assert tlds == {"com": 1, "example": 1, "net": 1, "org": 1}
    assert document["by_tld"]["counted"] == 4
    organizations = {
        row["organization"]: row["leaves"] for row in document["by_subject_organization"]["rows"]
    }
    assert organizations == {"Example Org": 1}
    countries = {row["country"]: row["leaves"] for row in document["by_subject_country"]["rows"]}
    assert countries == {"US": 1}
    assert document["dns"] == {
        "leaves_with_san": 2,
        "leaves_without_san": 0,
        "leaves_with_wildcard": 1,
    }
    logged = {row["ca"]: row["leaves"] for row in document["by_logged_ca"]["rows"]}
    assert logged["unset"] == 2
    assert logged["false"] == 0
    kinds = {row["entry_type"]: row["leaves"] for row in document["by_entry_type"]["rows"]}
    assert kinds["x509"] == 2
    capped = rollup([slug], limit=1)
    assert capped["leaves"] == 1
    assert capped["notes"] == ["example-log: count stopped at 1 leaves"]
    assert validate(capped) == []

    refused = dict(document)
    refused["may_claim_absent"] = True
    assert validate(refused)

    destination = tmp_path / "aggregates.json"
    write_rollup(destination, document)
    assert read_rollup(destination) == document

    coverage = coverage_from_cursors([slug])
    index = tmp_path / "index.sqlite"
    with listening(index, coverage, aggregates=document) as (_host, port):
        status, body = _get(port, "/aggregates")
    assert status == 200
    assert body["grade"] == "observed"
    assert body["may_claim_absent"] is False
    assert body["leaves"] == 2
    with listening(index, coverage) as (_host, port):
        status, body = _get(port, "/aggregates")
    assert status == 200
    assert body["grade"] == "unbuilt"
    assert body["may_claim_absent"] is False
    assert body["leaves"] == 0
    assert validate(body) == []


def test_an_empty_directory_is_not_in_stored_prefix(tmp_path: Path) -> None:
    slug = tmp_path / "empty-log"
    _cursor(slug, next_index=0, tree_size=4)
    document = rollup([slug])
    assert document["leaves"] == 0
    assert document["grade"] == "not-in-stored-prefix"
    assert document["may_claim_absent"] is False
    assert document["coverage"]["state"] == "not-walked"
    assert validate(document) == []
    assert document["by_issuer"]["rows"] == []
    assert document["by_tld"]["distinct"] == 0


def _named_leaf(ca_key: ec.EllipticCurvePrivateKey, ca: x509.Certificate) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name(
                [
                    x509.NameAttribute(NameOID.COUNTRY_NAME, "US"),
                    x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example Org"),
                    x509.NameAttribute(NameOID.COMMON_NAME, "www.example.com"),
                ]
            )
        )
        .issuer_name(ca.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("example.com"),
                    x509.DNSName("example.net"),
                    x509.DNSName("*.cdn.example"),
                ]
            ),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )


def _cursor(directory: Path, *, next_index: int, tree_size: int) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "certledger.preserve-cursor/1",
        "log_id": _LOG_ID.hex(),
        "origin": _ORIGIN,
        "next_index": next_index,
        "head": {"tree_size": tree_size},
    }
    (directory / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")


def _pack(index: int, leaf: bytes, extra: bytes) -> bytes:
    return b"CLE1" + struct.pack(">QII", index, len(leaf), len(extra)) + leaf + extra


def _get(port: int, path: str) -> tuple[int, dict[str, object]]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        body = response.read()
        status = response.status
    finally:
        client.close()
    parsed = json.loads(body.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed


def test_read_rollup_refuses_a_missing_file(tmp_path: Path) -> None:
    with pytest.raises(CertLedgerError):
        read_rollup(tmp_path / "missing.json")
