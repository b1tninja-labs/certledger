"""One stored leaf, opened from the log slug and leaf index a filter hit already carries.

The shard stays under `tmp_path`. Nothing here reads `CERTLEDGER_DATA`.
"""

from __future__ import annotations

import datetime
import http.client
import json
import struct
from pathlib import Path

from conftest import make_ca
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from test_attribution import _der, x509_entry

from certledger.leafview import certificate_bytes, validate, view_leaf
from certledger.querycover import coverage_from_cursors
from certledger.queryserve import listening

_LOG_ID = bytes(range(32))
_ORIGIN = "https://ct.example.test/2026h1"


def test_a_filter_hit_opens_the_stored_certificate(tmp_path: Path) -> None:
    root_key, root = make_ca()
    signing = _code_signing(root_key, root)
    slug = tmp_path / "example-log"
    _cursor(slug, next_index=8, tree_size=40)
    leaf, extra = x509_entry(_der(signing), [_der(root)])
    (slug / "shard-000000.cle1").write_bytes(_pack(6, leaf, extra))
    coverage = coverage_from_cursors([slug])

    document = view_leaf(tmp_path, "example-log", 6, coverage)

    assert validate(document) == []
    assert document["grade"] == "observed"
    assert document["may_claim_absent"] is False
    assert document["coverage"]["logs"][0]["complete"] is False
    assert document["entry_type"] == "x509"
    assert document["subject_cn"] == ["Rockstar Games, Inc."]
    assert document["issuer_cn"] == ["certledger test CA"]
    assert document["code_signing"] is True
    assert document["subordinate_ca"] is False
    assert "digitalSignature" in document["key_usage"]
    assert document["extended_key_usage"] == ["codeSigning"]
    assert document["dns_names"] == []
    assert document["serial"]
    assert document["not_before"].endswith("Z")
    assert document["not_after"].endswith("Z")
    assert len(document["identity"]) == 64

    missing = view_leaf(tmp_path, "example-log", 7, coverage)
    assert validate(missing) == []
    assert missing["grade"] == "none-seen-partial"
    assert missing["may_claim_absent"] is False
    assert missing["identity"] is None

    refused = view_leaf(tmp_path, "../example-log", 6, coverage)
    assert refused["grade"] == "refused"
    assert validate(refused) == []

    index = tmp_path / "index.sqlite"
    with listening(index, coverage, entries=tmp_path) as (_host, port):
        status, body = _get(port, "/leaf/example-log/6")
        miss_status, miss = _get(port, "/leaf/example-log/7")
        page_status, page = _get_html(port, "/leaf/example-log/6")
        home_status, home = _get_html(port, "/")
        cert_status, cert_body, cert_type = _get_bytes(port, "/leaf/example-log/6")
    assert status == 200
    assert body["subject_cn"] == ["Rockstar Games, Inc."]
    assert body["code_signing"] is True
    assert body["may_claim_absent"] is False
    assert miss_status == 200
    assert miss["grade"] == "none-seen-partial"
    assert page_status == 200
    assert "Rockstar Games, Inc." in page
    assert "code signing" in page
    assert 'data-open="/leaf/example-log/6"' in page
    assert 'id="certificate-app" class="sheet"' in page
    assert home_status == 200
    assert "/filter/code-signing" in home
    stored = _der(signing)
    assert certificate_bytes(tmp_path, "example-log", 6) == stored
    assert certificate_bytes(tmp_path, "example-log", 7) is None
    assert cert_status == 200
    assert cert_type == "application/pkix-cert"
    assert cert_body == stored


def _code_signing(
    issuer_key: ec.EllipticCurvePrivateKey, issuer: x509.Certificate
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Rockstar Games, Inc.")]))
        .issuer_name(issuer.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(0xD88C08F566D2B1F0C194DB1F8CAC9A9)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CODE_SIGNING]), critical=False)
        .sign(issuer_key, hashes.SHA256())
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


def _get_html(port: int, path: str) -> tuple[int, str]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path, headers={"Accept": "text/html"})
        response = client.getresponse()
        body = response.read()
        status = response.status
        content_type = response.getheader("Content-Type")
    finally:
        client.close()
    assert content_type is not None
    assert content_type.startswith("text/html")
    return status, body.decode("utf-8")


def _get_bytes(port: int, path: str) -> tuple[int, bytes, str]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path, headers={"Accept": "application/pkix-cert"})
        response = client.getresponse()
        body = response.read()
        status = response.status
        content_type = response.getheader("Content-Type", "")
    finally:
        client.close()
    return status, body, content_type.split(";", 1)[0]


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
