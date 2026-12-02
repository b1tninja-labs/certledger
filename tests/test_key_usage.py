"""Key-usage filters over a stored prefix.

Shards and the index stay under `tmp_path`. Nothing here reads `CERTLEDGER_DATA`.
"""

from __future__ import annotations

import datetime
import http.client
import json
import struct
from pathlib import Path
from typing import cast

from conftest import make_ca
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier
from pkix.usage import ANY_EXTENDED_KEY_USAGE, ID_KP_CODE_SIGNING
from test_attribution import _der, x509_entry

from certledger.keyuse import CODE_SIGNING_OID
from certledger.queryanswer import answer_eku, answer_filter, answer_usage, validate
from certledger.querycover import coverage_from_cursors
from certledger.queryindex import build_index
from certledger.queryrollup import rollup
from certledger.queryrollup import validate as validate_rollup
from certledger.queryschema import connect
from certledger.queryserve import listening

_LOG_ID = bytes(range(32))
_ORIGIN = "https://ct.example.test/2026h1"
_ANY = ObjectIdentifier(ANY_EXTENDED_KEY_USAGE)


def test_subordinate_ca_and_code_signing_are_separate_filters(tmp_path: Path) -> None:
    root_key, root = make_ca()
    subordinate = _issued(
        root_key,
        root,
        "Sub CA",
        ca=True,
        key_usage=_cert_sign(crl_sign=True),
    )
    self_key = ec.generate_private_key(ec.SECP256R1())
    self_issued = _self_signed(self_key, "Self CA", key_usage=_cert_sign(crl_sign=True))
    signing = _issued(
        root_key,
        root,
        "signer.example",
        ca=False,
        key_usage=_bits(digital_signature=True),
        eku=[ExtendedKeyUsageOID.CODE_SIGNING],
    )
    not_ca = _issued(
        root_key,
        root,
        "not-a-ca.example",
        ca=False,
        key_usage=_cert_sign(crl_sign=False),
    )
    unrestricted = _issued(
        root_key,
        root,
        "any.example",
        ca=False,
        key_usage=_bits(digital_signature=True),
        eku=[_ANY],
    )
    slug = tmp_path / "example-log"
    _cursor(slug, next_index=5, tree_size=20)
    certs = [subordinate, self_issued, signing, not_ca, unrestricted]
    framed = b"".join(
        _pack(index, *x509_entry(_der(cert), [_der(root)])) for index, cert in enumerate(certs)
    )
    (slug / "shard-000000.cle1").write_bytes(framed)

    destination = tmp_path / "index.sqlite"
    assert build_index([slug], destination)["leaves"] == 5
    coverage = coverage_from_cursors([slug])
    connection = connect(destination)
    try:
        usage = answer_usage(connection, "keyCertSign", coverage)
        subordinate_view = answer_filter(connection, "subordinate-ca", coverage)
        by_purpose = answer_eku(connection, "codeSigning", coverage)
        by_filter = answer_filter(connection, "code-signing", coverage)
        any_purpose = answer_eku(connection, "anyExtendedKeyUsage", coverage)
        refused = answer_usage(connection, "notABit", coverage)
    finally:
        connection.close()

    assert validate(usage) == []
    assert usage["grade"] == "observed"
    assert usage["may_claim_absent"] is False
    assert usage["query"] == {"kind": "usage", "value": "keyCertSign"}
    assert {hit["leaf_index"] for hit in usage["hits"]} == {0, 1, 3}
    assert usage["coverage"]["logs"][0]["complete"] is False

    assert validate(subordinate_view) == []
    assert subordinate_view["grade"] == "observed"
    assert subordinate_view["query"] == {"kind": "filter", "value": "subordinate-ca"}
    assert [hit["leaf_index"] for hit in subordinate_view["hits"]] == [0]
    assert subordinate_view["hits"][0]["subject_cn"] == "Sub CA"
    assert by_filter["hits"][0]["subject_cn"] == "signer.example"
    assert subordinate_view["may_claim_absent"] is False

    assert by_purpose["query"] == {"kind": "eku", "value": "codeSigning"}
    assert by_filter["query"] == {"kind": "filter", "value": "code-signing"}
    assert [hit["leaf_index"] for hit in by_purpose["hits"]] == [2]
    assert [hit["identity"] for hit in by_filter["hits"]] == [
        hit["identity"] for hit in by_purpose["hits"]
    ]
    assert CODE_SIGNING_OID == ID_KP_CODE_SIGNING
    assert validate(by_purpose) == []
    assert validate(by_filter) == []

    assert [hit["leaf_index"] for hit in any_purpose["hits"]] == [4]
    assert any_purpose["hit_count"] == 1
    assert refused["grade"] == "refused"
    assert refused["hits"] == []
    assert validate(refused) == []

    document = rollup([slug])
    assert validate_rollup(document) == []
    assert document["subordinate_ca"] == 1
    assert document["code_signing"] == 1
    bits = {row["bit"]: row["leaves"] for row in document["by_key_usage"]["rows"]}
    assert bits["keyCertSign"] == 3
    assert bits["cRLSign"] == 2
    assert bits["digitalSignature"] == 2
    purposes = {row["purpose"]: row["leaves"] for row in document["by_extended_key_usage"]["rows"]}
    assert purposes == {"anyExtendedKeyUsage": 1, "codeSigning": 1}

    with listening(destination, coverage, aggregates=document) as (_host, port):
        status, body = _get(port, "/filter/subordinate-ca")
        purpose_status, purpose_body = _get(port, "/eku/codeSigning")
        filter_status, filter_body = _get(port, "/filter/code-signing")
        usage_status, usage_body = _get(port, "/usage/keyCertSign")
        bad_status, bad_body = _get(port, "/usage/notABit")
    assert status == 200
    assert body["hit_count"] == 1
    assert body["may_claim_absent"] is False
    assert purpose_status == 200
    assert cast(dict[str, object], purpose_body["query"])["value"] == "codeSigning"
    assert filter_status == 200
    assert filter_body["hit_count"] == purpose_body["hit_count"] == 1
    assert usage_status == 200
    assert usage_body["hit_count"] == 3
    assert bad_status == 400
    assert bad_body["grade"] == "refused"


def _cert_sign(*, crl_sign: bool) -> x509.KeyUsage:
    return _bits(key_cert_sign=True, crl_sign=crl_sign)


def _bits(
    *,
    digital_signature: bool = False,
    key_cert_sign: bool = False,
    crl_sign: bool = False,
) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=digital_signature,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=key_cert_sign,
        crl_sign=crl_sign,
        encipher_only=False,
        decipher_only=False,
    )


def _issued(
    issuer_key: ec.EllipticCurvePrivateKey,
    issuer: x509.Certificate,
    name: str,
    *,
    ca: bool,
    key_usage: x509.KeyUsage,
    eku: list[ObjectIdentifier] | None = None,
) -> x509.Certificate:
    low, high = _window()
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(issuer.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(low)
        .not_valid_after(high)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(key_usage, critical=True)
    )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    return builder.sign(issuer_key, hashes.SHA256())


def _self_signed(
    key: ec.EllipticCurvePrivateKey, name: str, *, key_usage: x509.KeyUsage
) -> x509.Certificate:
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    low, high = _window()
    return (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(low)
        .not_valid_after(high)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(key_usage, critical=True)
        .sign(key, hashes.SHA256())
    )


def _window() -> tuple[datetime.datetime, datetime.datetime]:
    now = datetime.datetime.now(datetime.UTC)
    return now - datetime.timedelta(days=1), now + datetime.timedelta(days=30)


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
