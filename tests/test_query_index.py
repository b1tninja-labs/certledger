"""`cl.query-index`: stored leaves become pointers, and the certificate bytes stay in the shard.

Every database and every shard is under `tmp_path`. Nothing here reads `CERTLEDGER_DATA`
or opens a multi-MB harvest file, and nothing fetches.
"""

from __future__ import annotations

import datetime
import hashlib
import importlib.util
import json
import re
import struct
from pathlib import Path
from typing import Any

import pytest
from asn1core import parse_certificate
from conftest import make_ca, make_leaf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ctspy.entry import TimestampedEntry, X509Entry
from ctspy.tiles import FULL_WIDTH
from test_attribution import _der, _spki_sha256, make_precert, precert_entry, x509_entry

from certledger.harvestio import HarvestFormatError, preserve_receipt, record_from_cle1
from certledger.names import names_of
from certledger.queryindex import build_index, issuer_from_stored_der
from certledger.queryschema import INDEX_SCHEMA, connect
from certledger.tileio import iter_tile_leaves
from certledger.tiles import record_from_tile_leaf

_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_ORIGIN = "https://ct.example.test/2026h1"
_LOG_ID = bytes(range(32))


def _pack(index: int, leaf: bytes, extra: bytes) -> bytes:
    """The on-disk CLE1 frame, written here so the reader is not the only definition of it."""
    return b"CLE1" + struct.pack(">QII", index, len(leaf), len(extra)) + leaf + extra


def _cursor(directory: Path, log_id: bytes, schema: str) -> None:
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": schema,
        "log_id": log_id.hex(),
        "origin": _ORIGIN,
        "monitoring_url": "https://tiles.example.test/2026h1",
        "transport_verified": True,
    }
    (directory / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")


def _blobs(row: Any) -> None:
    for column in ("identity", "issuer", "subject_spki"):
        value = row[column]
        assert value is None or (isinstance(value, bytes) and len(value) == 32)


def test_a_shard_indexes_identity_issuer_and_name_without_storing_the_certificate(
    tmp_path: Path,
) -> None:
    ca_key, ca = make_ca()
    _, leaf = make_leaf(ca_key, ca, "indexed.example")
    leaf_der = _der(leaf)
    ca_der = _der(ca)
    leaf_input, extra = x509_entry(leaf_der, [ca_der])
    slug = tmp_path / "example-log"
    _cursor(slug, _LOG_ID, "certledger.preserve-cursor/1")
    framed = _pack(41, leaf_input, extra)
    assert framed[:4] == b"CLE1"
    (slug / "shard-000000.cle1").write_bytes(framed)
    record = record_from_cle1(
        41,
        leaf_input,
        extra,
        log_id=_LOG_ID,
        receipt=preserve_receipt(_ORIGIN),
    )
    parsed = record.signed_certificate()
    assert parsed is not None
    subject_spki = hashlib.sha256(parsed.subject_public_key_info).digest()
    issuer_spki = hashlib.sha256(parse_certificate(ca_der).subject_public_key_info).digest()

    destination = tmp_path / "out" / "index.sqlite"
    counts = build_index([slug], destination)

    assert counts == {"leaves": 1, "names": 1, "logs": 1}
    connection = connect(destination)
    try:
        rows = connection.execute("SELECT * FROM leaves").fetchall()
        assert len(rows) == 1
        row = rows[0]
        assert row["log_slug"] == "example-log"
        assert row["leaf_index"] == 41
        assert row["identity"] == record.identity
        assert len(row["identity"]) == 32
        assert row["entry_type"] == "x509"
        assert row["issuer"] == record.issuer == issuer_spki
        assert row["issuer_authenticated"] == 0
        assert record.issuer_authenticated is False
        assert row["subject_spki"] == record.subject_spki_sha256 == subject_spki
        assert row["issuer"] != row["subject_spki"]
        assert row["serial"] == format(parsed.serial, "x")
        common_names = names_of(parsed).cn
        assert row["subject_cn"] == (", ".join(common_names) if common_names else None)
        assert row["timestamp_ms"] == 1_700_000_000_000
        moment = parsed.validity.not_before
        if moment.tzinfo is None:
            moment = moment.replace(tzinfo=datetime.UTC)
        elapsed = moment - datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
        expected = (elapsed.days * 86_400 + elapsed.seconds) * 1000 + elapsed.microseconds // 1000
        assert row["not_before_ms"] == expected
        assert isinstance(row["serial"], str)
        assert row["serial"] == row["serial"].lower()
        assert not row["serial"].startswith("0x")
        _blobs(row)
        stored_names = [item["name"] for item in connection.execute("SELECT name FROM names")]
        assert stored_names == list(names_of(parsed).dns)
        assert stored_names == ["indexed.example"]
        meta = {
            item["key"]: item["value"] for item in connection.execute("SELECT key, value FROM meta")
        }
        assert meta["schema"] == INDEX_SCHEMA
        assert meta["leaf_count"] == "1"
        assert meta["name_count"] == "1"
        assert _STAMP.fullmatch(meta["built_utc"])
        counted = connection.execute("SELECT COUNT(*) AS n FROM leaves").fetchone()
        named = connection.execute("SELECT COUNT(*) AS n FROM names").fetchone()
        assert counted is not None
        assert named is not None
        assert (counted["n"], named["n"]) == (counts["leaves"], counts["names"])
    finally:
        connection.close()
    raw = destination.read_bytes()
    assert len(leaf_der) > 32
    assert leaf_der not in raw
    assert ca_der not in raw


def test_issuer_from_stored_der_requires_the_file_hash(tmp_path: Path) -> None:
    _ca_key, ca = make_ca()
    ca_der = _der(ca)
    fingerprint = hashlib.sha256(ca_der).digest()
    expected = hashlib.sha256(parse_certificate(ca_der).subject_public_key_info).digest()
    assert (
        expected
        == hashlib.sha256(
            ca.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        ).digest()
    )
    issuers = tmp_path / "issuers"
    issuers.mkdir()
    (issuers / f"{fingerprint.hex()}.der").write_bytes(ca_der)
    assert issuer_from_stored_der(tmp_path, fingerprint) == expected
    assert len(expected) == 32

    mismatched = hashlib.sha256(b"not the certificate").digest()
    (issuers / f"{mismatched.hex()}.der").write_bytes(ca_der)
    assert issuer_from_stored_der(tmp_path, mismatched) is None
    assert issuer_from_stored_der(tmp_path, b"\xab" * 32) is None
    assert issuer_from_stored_der(tmp_path, b"\x00" * 31) is None

    junk = b"this is not a certificate"
    junk_hash = hashlib.sha256(junk).digest()
    (issuers / f"{junk_hash.hex()}.der").write_bytes(junk)
    assert issuer_from_stored_der(tmp_path, junk_hash) is None


def test_a_tile_uses_the_log_index_and_an_unauthenticated_issuer_file(tmp_path: Path) -> None:
    ca_key, ca = make_ca()
    _, first = make_leaf(ca_key, ca, "tile.example")
    _, second = make_leaf(ca_key, ca, "other.example")
    ca_der = _der(ca)
    fingerprint = hashlib.sha256(ca_der).digest()
    missing = hashlib.sha256(b"no stored issuer").digest()
    slug = tmp_path / "tiled-log"
    _cursor(slug, _LOG_ID, "certledger.preserve-tiles-cursor/1")
    tiles = slug / "tiles"
    tiles.mkdir()
    (tiles / "tile-data-00000001.bin").write_bytes(
        _tile_leaf(_der(first), fingerprint) + _tile_leaf(_der(second), missing)
    )
    (slug / "issuers").mkdir()
    (slug / "issuers" / f"{fingerprint.hex()}.der").write_bytes(ca_der)
    spki = hashlib.sha256(parse_certificate(ca_der).subject_public_key_info).digest()

    destination = tmp_path / "tiles.sqlite"
    counts = build_index([slug], destination)

    assert counts == {"leaves": 2, "names": 2, "logs": 1}
    connection = connect(destination)
    try:
        rows = connection.execute("SELECT * FROM leaves ORDER BY leaf_index").fetchall()
        assert [row["leaf_index"] for row in rows] == [
            1 * FULL_WIDTH + 0,
            1 * FULL_WIDTH + 1,
        ]
        assert rows[0]["issuer"] == spki
        assert rows[0]["issuer_authenticated"] == 0
        assert rows[1]["issuer"] is None
        assert rows[1]["issuer_authenticated"] == 0
        assert {row["entry_type"] for row in rows} == {"x509"}
        for row in rows:
            _blobs(row)
        names = {row["name"] for row in connection.execute("SELECT name FROM names")}
        assert names == {"tile.example", "other.example"}
        tile_index, position, tile_leaf = next(iter_tile_leaves(slug))
        assert (tile_index, position) == (1, 0)
        reference = record_from_tile_leaf(
            tile_leaf,
            log_id=_LOG_ID,
            index=tile_index * FULL_WIDTH + position,
            receipt=preserve_receipt("https://tiles.example.test/2026h1"),
        )
        assert reference.issuer is None
        assert reference.issuer_authenticated is False
        assert rows[0]["identity"] == reference.identity
    finally:
        connection.close()


def test_a_cn_only_certificate_adds_no_name_and_formats_the_serial(tmp_path: Path) -> None:
    ca_key, ca = make_ca()
    leaf_der = _cn_only(ca_key, ca, serial=255, common_name="Only.Example")
    leaf_input, extra = x509_entry(leaf_der, [_der(ca)])
    slug = tmp_path / "cn-log"
    _cursor(slug, _LOG_ID, "certledger.preserve-cursor/1")
    (slug / "shard-000000.cle1").write_bytes(_pack(3, leaf_input, extra))

    destination = tmp_path / "cn.sqlite"
    counts = build_index([slug], destination)

    assert counts == {"leaves": 1, "names": 0, "logs": 1}
    connection = connect(destination)
    try:
        row = connection.execute("SELECT serial, issuer_authenticated FROM leaves").fetchone()
        assert row is not None
        assert row["serial"] == "ff"
        assert row["issuer_authenticated"] == 0
        assert connection.execute("SELECT COUNT(*) AS n FROM names").fetchone()["n"] == 0
        assert (
            connection.execute(
                "SELECT COUNT(*) AS n FROM names WHERE name = ?", ("only.example",)
            ).fetchone()["n"]
            == 0
        )
    finally:
        connection.close()


def test_a_precert_keeps_the_leaf_issuer_key_hash(tmp_path: Path) -> None:
    ca_key, ca = make_ca()
    precert = make_precert(ca_key, ca)
    issuer_hash = _spki_sha256(ca)
    leaf_input, extra = precert_entry(precert, issuer_hash, [_der(ca)])
    slug = tmp_path / "precert-log"
    _cursor(slug, _LOG_ID, "certledger.preserve-cursor/1")
    (slug / "shard-000000.cle1").write_bytes(_pack(9, leaf_input, extra))
    # A file whose name is not the precert's issuer must not replace the leaf hash.
    (slug / "issuers").mkdir()
    (slug / "issuers" / f"{hashlib.sha256(_der(ca)).hexdigest()}.der").write_bytes(_der(ca))

    counts = build_index([slug], tmp_path / "precert.sqlite")
    assert counts["leaves"] == 1
    assert counts["names"] == 0
    connection = connect(tmp_path / "precert.sqlite")
    try:
        row = connection.execute("SELECT * FROM leaves").fetchone()
        assert row is not None
        assert row["entry_type"] == "precert"
        assert row["issuer"] == issuer_hash
        assert row["issuer_authenticated"] == 1
        assert row["serial"]
        assert connection.execute("SELECT COUNT(*) AS n FROM names").fetchone()["n"] == 0
    finally:
        connection.close()


def test_limit_caps_leaves_per_directory(tmp_path: Path) -> None:
    first = tmp_path / "log-a"
    second = tmp_path / "log-b"
    _cursor(first, _LOG_ID, "certledger.preserve-cursor/1")
    _cursor(second, bytes(reversed(range(32))), "certledger.preserve-cursor/1")
    _append_leaf(first, 5, "a-one.example")
    _append_leaf(first, 6, "a-two.example")
    _append_leaf(second, 8, "b-one.example")
    _append_leaf(second, 9, "b-two.example")

    counts = build_index([first, second], tmp_path / "limited.sqlite", limit=1)

    assert counts == {"leaves": 2, "names": 2, "logs": 2}
    connection = connect(tmp_path / "limited.sqlite")
    try:
        found = {
            (row["log_slug"], row["leaf_index"])
            for row in connection.execute("SELECT log_slug, leaf_index FROM leaves")
        }
        assert found == {("log-a", 5), ("log-b", 8)}
    finally:
        connection.close()


def test_a_failed_build_leaves_the_destination_unchanged(tmp_path: Path) -> None:
    slug = tmp_path / "good-log"
    _cursor(slug, _LOG_ID, "certledger.preserve-cursor/1")
    _append_leaf(slug, 1, "kept.example")
    out_dir = tmp_path / "out"
    destination = out_dir / "index.sqlite"
    first = build_index([slug], destination)
    assert first["leaves"] == 1
    before = destination.read_bytes()

    broken = tmp_path / "broken-log"
    _cursor(broken, _LOG_ID, "certledger.preserve-cursor/1")
    (broken / "shard-000000.cle1").write_bytes(
        _pack(0, b"ok-leaf", b"") + b"CLE1" + struct.pack(">QII", 1, 4, 0) + b"no"
    )
    with pytest.raises(HarvestFormatError):
        build_index([broken], destination)

    assert destination.read_bytes() == before
    assert [path.name for path in out_dir.iterdir()] == ["index.sqlite"]
    connection = connect(destination)
    try:
        row = connection.execute("SELECT leaf_index, log_slug FROM leaves").fetchone()
        assert row is not None
        assert (row["log_slug"], row["leaf_index"]) == ("good-log", 1)
    finally:
        connection.close()


def test_a_rebuild_replaces_the_previous_index(tmp_path: Path) -> None:
    first = tmp_path / "old-log"
    second = tmp_path / "new-log"
    _cursor(first, _LOG_ID, "certledger.preserve-cursor/1")
    _cursor(second, _LOG_ID, "certledger.preserve-cursor/1")
    _append_leaf(first, 1, "old.example")
    _append_leaf(second, 2, "new.example")
    destination = tmp_path / "index.sqlite"
    build_index([first], destination)
    counts = build_index([second], destination)
    assert counts == {"leaves": 1, "names": 1, "logs": 1}
    connection = connect(destination)
    try:
        rows = connection.execute("SELECT log_slug, leaf_index FROM leaves").fetchall()
        assert [(row["log_slug"], row["leaf_index"]) for row in rows] == [("new-log", 2)]
    finally:
        connection.close()


def test_the_cli_indexes_named_directories_without_the_data_root(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    slug = tmp_path / "cli-log"
    _cursor(slug, _LOG_ID, "certledger.preserve-cursor/1")
    _append_leaf(slug, 4, "cli.example")
    destination = tmp_path / "query" / "index.sqlite"
    module = _cli()

    def refuse(*_args: object, **_kwargs: object) -> Path:
        raise AssertionError("data_root must not be used when --slug and --out are set")

    monkeypatch.setattr(module, "data_root", refuse)
    code = module.main(["--slug", str(slug), "--out", str(destination), "--limit", "10"])
    assert code == 0
    captured = capsys.readouterr()
    assert captured.out.strip() == "leaves 1 names 1 logs 1"
    assert destination.is_file()

    entries = tmp_path / "entries"
    other = entries / "other-log"
    _cursor(other, _LOG_ID, "certledger.preserve-cursor/1")
    _append_leaf(other, 7, "other.example")
    (entries / "notes.txt").write_text("not a slug", encoding="utf-8")
    listed = tmp_path / "listed.sqlite"
    code = module.main(["--entries", str(entries), "--out", str(listed)])
    assert code == 0
    assert capsys.readouterr().out.strip() == "leaves 1 names 1 logs 1"


def _append_leaf(directory: Path, index: int, host: str) -> None:
    ca_key, ca = make_ca()
    _, leaf = make_leaf(ca_key, ca, host)
    leaf_input, extra = x509_entry(_der(leaf), [_der(ca)])
    with (directory / "shard-000000.cle1").open("ab") as handle:
        handle.write(_pack(index, leaf_input, extra))


def _tile_leaf(certificate: bytes, fingerprint: bytes) -> bytes:
    entry = TimestampedEntry(
        timestamp=1_700_000_000_000,
        entry=X509Entry(certificate=certificate),
        extensions=b"",
    )
    return entry.transcript() + len(fingerprint).to_bytes(2, "big") + fingerprint


def _cn_only(
    ca_key: ec.EllipticCurvePrivateKey,
    ca: x509.Certificate,
    *,
    serial: int,
    common_name: str,
) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common_name)]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .sign(ca_key, hashes.SHA256())
    )
    return cert.public_bytes(serialization.Encoding.DER)


def _cli() -> Any:
    path = Path(__file__).resolve().parents[1] / "tools" / "query_index.py"
    spec = importlib.util.spec_from_file_location("query_index_cli", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
