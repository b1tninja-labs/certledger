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


def test_a_pair_reports_the_gap_between_log_timestamps(tmp_path: Path) -> None:
    connection = connect(tmp_path / "index.sqlite")
    try:
        issuer = b"" * 32
        # Leaf order and clock order are given in different directions on purpose: the
        # earlier leaf is the lower index, and every gap is later minus earlier.
        _leaf(connection, issuer, b"" * 32, "log-a", 4, "4", "gap.example")
        _stamp(connection, "log-a", 4, 1_000_000, 500_000)
        _leaf(connection, issuer, b"" * 32, "log-a", 9, "9", "gap.example")
        _stamp(connection, "log-a", 9, 1_090_000, 560_000)
        _leaf(connection, issuer, b"!" * 32, "log-a", 2, "2", "split.example")
        _stamp(connection, "log-a", 2, 7_000, 1_000)
        _leaf(connection, issuer, bytes([34]) * 32, "log-b", 8, "8", "split.example")
        _stamp(connection, "log-b", 8, 9_000, 2_000)
        _leaf(connection, issuer, b"1" * 32, "log-a", 5, "5", "unstamped.example")
        _leaf(connection, issuer, b"2" * 32, "log-a", 6, "6", "unstamped.example")
        _stamp(connection, "log-a", 6, 5_000, None)
        for number in range(3):
            _leaf(
                connection, issuer, bytes([0x40 + number]) * 32, "log-a", 20 + number, "c", "crowd"
            )
            _stamp(connection, "log-a", 20 + number, 1_000 * number, 0)
        connection.commit()
        document = summarize(connection)
    finally:
        connection.close()

    by_name = {row["name"]: row for row in document["pairs"]}
    pair = by_name["gap.example"]
    assert pair["earlier"]["timestamp_ms"] == 1_000_000
    assert pair["later"]["not_before_ms"] == 560_000
    assert pair["gap"] == {"timestamp_ms": 90_000, "not_before_ms": 60_000}
    assert by_name["split.example"]["order"] == "different-logs"
    assert by_name["split.example"]["gap"] is None
    assert by_name["unstamped.example"]["gap"] == {"timestamp_ms": None, "not_before_ms": None}
    assert "crowd" not in by_name
    assert document["crowded_names"] == 1
    assert document["schema"] == "certledger.reissue/2"
    assert document["may_claim_absent"] is False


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


def test_the_pair_list_is_capped_and_says_so_only_past_the_cap(tmp_path: Path) -> None:
    from certledger.reissue import HIT_CAP

    connection = connect(tmp_path / "index.sqlite")
    try:
        issuer = b"" * 32
        for number in range(HIT_CAP):
            name = f"n{number:03d}.example"
            _leaf(connection, issuer, b"" * 32, "log-a", 2 * number, "a", name)
            _leaf(connection, issuer, b"" * 32, "log-a", 2 * number + 1, "b", name)
        connection.commit()
        exact = summarize(connection)
        extra = "z.example"
        _leaf(connection, issuer, b"" * 32, "log-a", 1000, "a", extra)
        _leaf(connection, issuer, b"" * 32, "log-a", 1001, "b", extra)
        connection.commit()
        over = summarize(connection)
    finally:
        connection.close()

    assert exact["pair_count_shown"] == HIT_CAP
    assert exact["truncated"] is False
    assert over["pair_count_shown"] == HIT_CAP
    assert over["truncated"] is True


def test_a_name_that_carries_a_forbidden_phrase_is_refused(tmp_path: Path) -> None:
    connection = connect(tmp_path / "index.sqlite")
    try:
        issuer = b"" * 32
        _leaf(connection, issuer, b"" * 32, "log-a", 1, "1", "all certificates.example")
        _leaf(connection, issuer, b"" * 32, "log-a", 2, "2", "all certificates.example")
        connection.commit()
        with pytest.raises(ValueError, match="forbidden phrase"):
            summarize(connection)
    finally:
        connection.close()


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


def _stamp(
    connection: sqlite3.Connection, slug: str, index: int, stamp: int | None, not_before: int | None
) -> None:
    connection.execute(
        "UPDATE leaves SET timestamp_ms = ?, not_before_ms = ? WHERE log_slug = ? AND leaf_index = ?",
        (stamp, not_before, slug, index),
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
