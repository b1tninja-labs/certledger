"""Leaf-key census over synthetic CLE1 shards and one static-CT tile.

No multi-megabyte fixture is committed. Counts use asn1core ``curve_name`` strings and RSA
modulus bit lengths. Nothing here stores a weak-key verdict, and nothing emits a curve_id.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import struct
from pathlib import Path

import pytest
from asn1core.build.certificate import algorithm_identifier, ec_public_key
from asn1core.build.primitives import bit_string, null, sequence
from asn1core.keys import PublicKeyError, key_material
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID
from ctspy.tiles import parse_data_tile

from certledger.harvestio import iter_cle1_file
from certledger.leafcensus import classify_spki, format_report, run_census
from certledger.leafmeta import validate

COMMAND = "python tools/leaf_census.py"
LOG_ID = bytes(range(32))


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _spki(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _opaque24(data: bytes) -> bytes:
    return len(data).to_bytes(3, "big") + data


def _pack(index: int, leaf: bytes, extra: bytes) -> bytes:
    return b"CLE1" + struct.pack(">QII", index, len(leaf), len(extra)) + leaf + extra


def _x509_leaf(certificate: bytes) -> tuple[bytes, bytes]:
    leaf = b"\x00\x00" + (1_700_000_000_000).to_bytes(8, "big") + b"\x00\x00"
    leaf += _opaque24(certificate) + b"\x00\x00"
    return leaf, b"\x00\x00\x00"


def _precert_leaf(tbs: bytes, issuer_key_hash: bytes, submitted: bytes) -> tuple[bytes, bytes]:
    leaf = b"\x00\x00" + (1_700_000_000_000).to_bytes(8, "big") + b"\x00\x01"
    leaf += issuer_key_hash + _opaque24(tbs) + b"\x00\x00"
    return leaf, _opaque24(submitted)


def _cursor(directory: Path, *, tree_size: int = 1000, verified: bool = True) -> None:
    payload = {
        "schema": "certledger.preserve-cursor/1",
        "origin": "https://log.example.test/2026h1",
        "description": "Example Log",
        "log_id": base64.b64encode(LOG_ID).decode("ascii"),
        "started_utc": "2026-01-01T00:00:00Z",
        "updated_utc": "2026-01-02T00:00:00Z",
        "shard_index": 0,
        "transport_verified": False,
        "head": {
            "tree_size": tree_size,
            "timestamp": 1_700_000_000_000,
            "sha256_root_hash": base64.b64encode(b"\xab" * 32).decode("ascii"),
            "signature_verified": verified,
        },
    }
    (directory / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")


def _write_shard(directory: Path, records: list[tuple[int, bytes, bytes]]) -> None:
    (directory / "shard-000000.cle1").write_bytes(
        b"".join(_pack(index, leaf, extra) for index, leaf, extra in records)
    )


def _p256(name: str, *, ca: bool = False) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    return key, _cert(key, ca=ca, name=name)


def _cert(
    key: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey, *, ca: bool, name: str
) -> x509.Certificate:
    now = datetime.datetime.now(datetime.UTC)
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    return builder.sign(key, hashes.SHA256())


def _integer_tlv(octets: bytes) -> bytes:
    return bytes([0x02, len(octets)]) + octets


def test_classify_spki_uses_curve_names_and_keeps_a_negative_rsa_modulus() -> None:
    p256 = ec.generate_private_key(ec.SECP256R1())
    point = p256.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    compressed = bytes([2 + (point[-1] & 1)]) + point[1:33]
    compressed_spki = ec_public_key((1, 2, 840, 10045, 3, 1, 7), compressed)
    observed = classify_spki(compressed_spki)
    assert observed.curve_name == "P-256"
    assert observed.compressed is True
    assert observed.screenable is None
    assert observed.unscreenable == "compressed"

    p521 = ec.generate_private_key(ec.SECP521R1())
    p521_point = p521.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint
    )
    p521_obs = classify_spki(ec_public_key((1, 3, 132, 0, 35), p521_point))
    assert p521_obs.curve_name == "P-521"
    assert p521_obs.unscreenable == "P-521"
    assert p521_obs.screenable is None

    unnamed = classify_spki(ec_public_key((1, 3, 132, 0, 10), bytes([4]) + b"\x11" * 64))
    assert unnamed.curve_name is None
    assert unnamed.unscreenable == "unknown-curve"
    assert unnamed.family == "ec"

    ed = (
        ed25519.Ed25519PrivateKey.generate()
        .public_key()
        .public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
    ed_obs = classify_spki(ed)
    assert ed_obs.family == "eddsa"
    assert ed_obs.unscreenable == "other"

    modulus = b"\x81" + b"\x55" * 62 + b"\x23"
    rsa_key = sequence(_integer_tlv(modulus), _integer_tlv(b"\x01\x00\x01"))
    negative = sequence(
        algorithm_identifier((1, 2, 840, 113549, 1, 1, 1), null()),
        bit_string(rsa_key),
    )
    with pytest.raises(PublicKeyError):
        key_material(negative)
    kept = classify_spki(negative)
    assert kept.family == "rsa"
    assert kept.modulus_bits == 512
    assert kept.unscreenable == "rsa"
    assert kept.defect_rules == ("rsa-negative-modulus",)


def test_a_mixed_shard_counts_every_class_and_its_pem_meta_validates(tmp_path: Path) -> None:
    _, ca = _p256("ca.example", ca=True)
    _, leaf = _p256("leaf.example")
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    rsa_cert = _cert(rsa_key, ca=False, name="rsa.example")
    p521_key = ec.generate_private_key(ec.SECP521R1())
    p521_cert = _cert(p521_key, ca=False, name="p521.example")
    records = [
        (0, *_x509_leaf(_der(leaf))),
        (1, *_x509_leaf(_der(leaf))),
        (2, *_x509_leaf(_der(rsa_cert))),
        (3, *_x509_leaf(_der(p521_cert))),
        (4, *_x509_leaf(_der(ca))),
        (5, b"\x00\x00\x01not-a-leaf", b""),
    ]
    _write_shard(tmp_path, records)
    _cursor(tmp_path)
    # The frame is the one harvestio reads; this pins the test bytes to that reader.
    assert next(iter_cle1_file(tmp_path / "shard-000000.cle1"))[0] == 0

    out = tmp_path / "out"
    result = run_census(tmp_path, out, command=COMMAND)
    doc = result.document
    assert result.exit_code == 0
    assert doc["entries_read"] == 6
    assert doc["unreadable"] == 1
    assert doc["distinct_keys"] == 4
    assert doc["ca_certificates"] == 1
    assert doc["leaves_by_curve_name"]["P-256"] == 3
    assert doc["leaves_by_curve_name"]["P-521"] == 1
    assert doc["distinct_by_curve_name"]["P-256"] == 2
    assert doc["leaves_by_rsa_modulus_bits"] == {"2048": 1}
    assert doc["leaves_by_family"]["ec"] == 4
    assert doc["leaves_by_family"]["rsa"] == 1
    assert doc["screenable_distinct"] == {"P-256": 2}
    assert doc["unscreenable_distinct"] == {"P-521": 1, "rsa": 1}
    assert doc["by_entry_type"]["x509"] == 5
    assert doc["by_entry_type"]["opaque"] == 1
    assert doc["record_layout"]["emitted"] is False
    assert doc["record_layout"]["curve_id"] is None
    assert doc["record_layout"]["flags"] is None

    text = (out / "key-census.json").read_text(encoding="utf-8")
    assert '"verdict"' not in text
    assert "no_weak_keys" not in text
    assert "BEGIN PUBLIC KEY" not in text
    assert base64.b64encode(_spki(leaf)).decode("ascii") not in text

    pem = (out / "unscreenable.pem").read_text(encoding="ascii")
    assert pem.count("-----BEGIN PUBLIC KEY-----") == 2
    blocks = [
        base64.b64decode("".join(part.split("-----BEGIN PUBLIC KEY-----", 1)[1].split()))
        for part in pem.split("-----END PUBLIC KEY-----")
        if "-----BEGIN PUBLIC KEY-----" in part
    ]
    assert _spki(leaf) not in blocks
    assert _spki(ca) not in blocks
    assert _spki(rsa_cert) in blocks
    assert _spki(p521_cert) in blocks

    meta = json.loads((out / "unscreenable.meta.json").read_text(encoding="utf-8"))
    assert validate(meta) == []
    assert meta["shard"]["format"] == "pem"
    assert meta["curve_counts"] == {}
    assert meta["unscreenable"] == {"P-521": 1, "rsa": 1}
    assert meta["distinct_keys"] == 2
    assert meta["total_leaves"] == 2
    assert meta["ca_certificates"] == 0
    assert meta["segments"][0]["complete"] is False
    assert "not fixed-width" in meta["tool"]["command"]
    assert "curve_id" in meta["tool"]["command"]
    assert "key_material(lenient=True)" in meta["tool"]["command"]
    report = format_report(doc)
    assert "P-256: 3" in report
    assert "2048: 1" in report
    assert "records: not emitted" in report


def test_a_precert_key_comes_from_the_leaf_tbs_not_extra_data(tmp_path: Path) -> None:
    _, ca = _p256("ca.example", ca=True)
    _, leaf = _p256("leaf.example")
    # A different algorithm in extra_data: reading that unsigned certificate would count as RSA.
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    other = _cert(other_key, ca=False, name="other.example")
    issuer_hash = hashlib.sha256(_spki(ca)).digest()
    leaf_input, extra = _precert_leaf(leaf.tbs_certificate_bytes, issuer_hash, _der(other))
    _write_shard(tmp_path, [(0, leaf_input, extra)])
    _cursor(tmp_path)
    doc = run_census(tmp_path, tmp_path / "out", command=COMMAND).document
    assert doc["by_entry_type"] == {"precert": 1}
    assert doc["leaves_by_curve_name"] == {"P-256": 1}
    assert doc["distinct_keys"] == 1
    assert doc["unscreenable_distinct"] == {}
    pem = tmp_path / "out" / "unscreenable.pem"
    assert not pem.exists()
    assert doc["meta"] is None
    assert "curve_id" in doc["meta_skipped"]


def test_resume_does_not_double_count_and_fresh_restarts(tmp_path: Path) -> None:
    _, first = _p256("one.example")
    _, second = _p256("two.example")
    _write_shard(
        tmp_path,
        [
            (0, *_x509_leaf(_der(first))),
            (1, *_x509_leaf(_der(second))),
        ],
    )
    _cursor(tmp_path)
    out = tmp_path / "out"
    assert run_census(tmp_path, out, command=COMMAND, limit=1).document["entries_read"] == 1
    assert run_census(tmp_path, out, command=COMMAND, limit=1).document["distinct_keys"] == 2
    again = run_census(tmp_path, out, command=COMMAND, limit=1).document
    assert again["entries_read"] == 2
    assert again["entries_this_run"] == 0
    assert again["distinct_by_curve_name"] == {"P-256": 2}
    restarted = run_census(tmp_path, out, command=COMMAND, limit=1, fresh=True).document
    assert restarted["entries_read"] == 1
    assert restarted["distinct_keys"] == 1


def test_a_truncated_tail_is_skipped_and_completed_on_the_next_run(tmp_path: Path) -> None:
    _, first = _p256("one.example")
    _, second = _p256("two.example")
    full = _pack(0, *_x509_leaf(_der(first))) + _pack(1, *_x509_leaf(_der(second)))
    shard = tmp_path / "shard-000000.cle1"
    shard.write_bytes(full[:-5])
    _cursor(tmp_path)
    out = tmp_path / "out"
    partial = run_census(tmp_path, out, command=COMMAND)
    assert partial.exit_code == 0
    assert partial.document["entries_read"] == 1
    assert "truncated" in partial.document["stopped"]
    shard.write_bytes(full)
    done = run_census(tmp_path, out, command=COMMAND)
    assert done.exit_code == 0
    assert done.document["entries_read"] == 2
    assert done.document["distinct_keys"] == 2
    assert done.document["stopped"] is None


def test_bad_magic_after_a_good_record_keeps_the_record_and_exits_nonzero(tmp_path: Path) -> None:
    _, leaf = _p256("one.example")
    _write_shard(tmp_path, [(0, *_x509_leaf(_der(leaf)))])
    shard = tmp_path / "shard-000000.cle1"
    shard.write_bytes(shard.read_bytes() + b"XXXX")
    _cursor(tmp_path)
    result = run_census(tmp_path, tmp_path / "out", command=COMMAND)
    assert result.exit_code == 1
    assert result.document["entries_read"] == 1
    assert "bad magic" in result.document["stopped"]


def test_a_data_tile_is_counted_with_the_same_curve_name(tmp_path: Path) -> None:
    _, leaf = _p256("tile.example")
    leaf_input, _extra = _x509_leaf(_der(leaf))
    tile = leaf_input[2:] + (0).to_bytes(2, "big")
    assert len(parse_data_tile(tile)) == 1
    tiles = tmp_path / "tiles"
    tiles.mkdir()
    (tiles / "tile-data-00000000.bin").write_bytes(tile)
    payload = {
        "schema": "certledger.preserve-tiles-cursor/1",
        "description": "Example Tile Log",
        "monitoring_url": "https://tiles.example.test/log",
        "log_id": base64.b64encode(LOG_ID).decode("ascii"),
        "started_utc": "2026-01-01T00:00:00Z",
        "updated_utc": "2026-01-02T00:00:00Z",
        "checkpoint_verified": True,
        "checkpoint": {
            "tree_size": 256,
            "sha256_root_hash": base64.b64encode(b"\xcd" * 32).decode("ascii"),
            "timestamp_ms": 1_700_000_000_000,
            "checkpoint_verified": True,
        },
    }
    (tmp_path / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")
    doc = run_census(tmp_path, tmp_path / "out", command=COMMAND).document
    assert doc["entries_read"] == 1
    assert doc["kind"] == "tiles"
    assert doc["leaves_by_curve_name"] == {"P-256": 1}
    assert doc["screenable_distinct"] == {"P-256": 1}
    assert doc["meta"] is None


def test_an_unverified_head_still_counts_and_does_not_get_a_meta(tmp_path: Path) -> None:
    rsa_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    cert = _cert(rsa_key, ca=False, name="rsa.example")
    _write_shard(tmp_path, [(0, *_x509_leaf(_der(cert)))])
    _cursor(tmp_path, verified=False)
    out = tmp_path / "out"
    doc = run_census(tmp_path, out, command=COMMAND).document
    assert doc["leaves_by_rsa_modulus_bits"] == {"2048": 1}
    assert (out / "unscreenable.pem").is_file()
    assert doc["meta"] is None
    assert "verified head" in doc["meta_skipped"]
    assert not (out / "unscreenable.meta.json").exists()
