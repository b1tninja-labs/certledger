"""A reissuance is a pair. The log does not carry the revocation reason."""

from __future__ import annotations

import http.client
import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from asn1core import Certificate, parse_certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from certledger.queryschema import connect, forbidden_strings
from certledger.queryserve import listening
from certledger.reissue import summarize
from certledger.revocation import check_certificate, crl_urls, fetch_crl, ocsp_urls

_COVERAGE = {"schema": "certledger.query-cover/1", "may_claim_absent": False}


def test_two_certificates_under_one_issuer_are_a_pair_and_three_are_not(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    connection = connect(index)
    try:
        issuer = b"\x11" * 32
        _leaf(connection, issuer, b"\x01" * 32, "log-a", 4, "4", "pair.example")
        _leaf(connection, issuer, b"\x02" * 32, "log-a", 9, "9", "pair.example")
        _leaf(connection, issuer, b"\x03" * 32, "log-a", 1, "1", "pair.example", "precert")
        for number in range(3):
            _leaf(
                connection,
                issuer,
                bytes([number + 1]) * 32,
                "log-a",
                20 + number,
                str(number),
                "crowd.example",
            )
        _leaf(connection, issuer, b"\x21" * 32, "log-a", 2, "2", "split.example")
        _leaf(connection, issuer, b"\x22" * 32, "log-b", 8, "8", "split.example")
        connection.commit()
        document = summarize(connection)
    finally:
        connection.close()

    assert forbidden_strings(document) == []
    assert document["may_claim_absent"] is False
    assert document["crowded_names"] == 1
    by_name = {row["name"]: row for row in document["pairs"]}
    assert by_name["pair.example"]["order"] == "same-log"
    assert by_name["pair.example"]["earlier"]["leaf_index"] == 4
    assert by_name["pair.example"]["later"]["leaf_index"] == 9
    assert by_name["split.example"]["order"] == "different-logs"
    assert by_name["split.example"]["earlier"] is None

    with listening(index, _COVERAGE) as (_host, port):
        status, body = _get(port, "/reissue")
    assert status == 200
    assert body["pair_count_shown"] == 2


def test_the_certificate_names_the_crl_and_the_reader_does_not_fetch_until_asked() -> None:
    certificate = _certificate_with_crl()
    assert crl_urls(certificate) == ["http://crl.example/list.crl"]
    assert ocsp_urls(certificate) == ["http://ocsp.example"]
    quiet = check_certificate(certificate, fetch=False)
    assert quiet["fetched"] is False
    assert quiet["listed"] is None
    assert quiet["may_claim_absent"] is False
    with pytest.raises(ValueError, match="http"):
        fetch_crl("file:///tmp/list.crl")
    asked = check_certificate(certificate, fetch=True, opener=lambda _url: b"not a list")
    assert asked["fetched"] is False
    assert asked["note"]


def _certificate_with_crl() -> Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, "example")])
    now = datetime.now(UTC)
    built = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(now)
        .not_valid_after(now + timedelta(days=1))
        .add_extension(
            x509.CRLDistributionPoints(
                [
                    x509.DistributionPoint(
                        full_name=[x509.UniformResourceIdentifier("http://crl.example/list.crl")],
                        relative_name=None,
                        reasons=None,
                        crl_issuer=None,
                    )
                ]
            ),
            critical=False,
        )
        .add_extension(
            x509.AuthorityInformationAccess(
                [
                    x509.AccessDescription(
                        x509.OID_OCSP,
                        x509.UniformResourceIdentifier("http://ocsp.example"),
                    )
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    return parse_certificate(built.public_bytes(serialization.Encoding.DER))


def _leaf(
    connection: sqlite3.Connection,
    issuer: bytes,
    identity: bytes,
    slug: str,
    index: int,
    serial: str,
    name: str,
    entry_type: str = "x509",
) -> None:
    connection.execute(
        "INSERT INTO leaves ("
        "log_slug, leaf_index, identity, entry_type, issuer, "
        "issuer_authenticated, subject_spki, serial"
        ") VALUES (?, ?, ?, ?, ?, 0, ?, ?)",
        (slug, index, identity, entry_type, issuer, b"\x00" * 32, serial),
    )
    connection.execute(
        "INSERT INTO names (name, log_slug, leaf_index) VALUES (?, ?, ?)",
        (name, slug, index),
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
    parsed = json.loads(payload.decode("utf-8"))
    assert isinstance(parsed, dict)
    return status, parsed
