"""`cl.sct-inclusion`: an embedded SCT's leaf is proved into a head this store accepted (RFC9162§8.1.5¶1).

The log here is synthetic and offline: an ephemeral key, a tree of leaves built as RFC6962§3.4¶4-5 defines them,
an STH signed by `sign_v1_head` and accepted into a `HeadStore` through the pinned key, and audit paths from
`ctspy.merkle.inclusion_path`. The SCT embedded in the final certificate is signed by the same log key over the
reconstructed precert entry (RFC6962§3.2¶9-10).
"""

from __future__ import annotations

import datetime
import hashlib
from pathlib import Path

from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from conftest import make_ca
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier
from ctspy import certscan, merkle
from ctspy.entry import PrecertEntry, TimestampedEntry, X509Entry

from certledger import HeadStore, KeyRing
from certledger.sctinclusion import InclusionOutcome, embedded_scts, prove_embedded_sct

ORIGIN = "https://ct.test.local/"
SCT_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
NOT_BEFORE = datetime.datetime(2026, 11, 1, tzinfo=datetime.UTC)
SCT_TIME = 1_790_000_000_000
MMD = 24 * 3600 * 1000
INDEX = 5


def _len2(data: bytes) -> bytes:
    return len(data).to_bytes(2, "big") + data


def _octet_string(data: bytes) -> bytes:
    size = len(data)
    if size < 0x80:
        return b"\x04" + bytes([size]) + data
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return b"\x04" + bytes([0x80 | len(octets)]) + octets + data


def _final(
    ca_key: ec.EllipticCurvePrivateKey,
    ca: x509.Certificate,
    key: ec.EllipticCurvePrivateKey,
    serial: int,
    sct_list: bytes,
) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "host.test")]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("host.test")]), critical=False)
        .add_extension(x509.UnrecognizedExtension(SCT_OID, _octet_string(sct_list)), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


class Log:
    """A synthetic v1 log: a key pinned in a ring, a leaf list, and a store that accepts its heads."""

    def __init__(self, tmp_path: Path) -> None:
        self.private, self.spki, self.log_id = ephemeral_log()
        self.ring = KeyRing.load(write_pins(tmp_path, [("Test Log", ORIGIN, self.spki)]))
        self.store = HeadStore()

    def sct_for(self, entry: TimestampedEntry) -> bytes:
        signature = self.private.sign(b"\x00\x00" + entry.transcript(), ec.ECDSA(hashes.SHA256()))
        return (
            b"\x00"
            + self.log_id
            + entry.timestamp.to_bytes(8, "big")
            + _len2(entry.extensions)
            + b"\x04\x03"
            + _len2(signature)
        )

    def accept(self, leaves: list[bytes], timestamp: int) -> None:
        sth = sign_v1_head(self.private, timestamp, len(leaves), merkle.tree_hash(leaves))
        self.store.accept(sth, self.ring, origin=ORIGIN, receipt=a_receipt())


def issue(log: Log) -> tuple[x509.Certificate, x509.Certificate, bytes]:
    """(final certificate with one embedded SCT from `log`, its CA, the leaf the log stored for the precert)."""
    ca_key, ca = make_ca()
    key = ec.generate_private_key(ec.SECP256R1())
    serial = x509.random_serial_number()
    placeholder = _final(ca_key, ca, key, serial, _len2(_len2(b"\x00")))
    tbs = certscan.tbs_without_sct(der(placeholder))
    issuer_key_hash = hashlib.sha256(
        ca.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).digest()
    entry = TimestampedEntry(SCT_TIME, PrecertEntry(issuer_key_hash, tbs), b"")
    final = _final(ca_key, ca, key, serial, _len2(_len2(log.sct_for(entry))))
    assert certscan.tbs_without_sct(der(final)) == tbs
    return final, ca, b"\x00\x00" + entry.transcript()


def filler(count: int) -> list[bytes]:
    return [
        b"\x00\x00" + TimestampedEntry(SCT_TIME - 1, X509Entry(bytes([0x30, i])), b"").transcript()
        for i in range(count)
    ]


def test_an_embedded_sct_leaf_is_proved_into_an_accepted_head(tmp_path: Path) -> None:
    log = Log(tmp_path)
    final, ca, logged = issue(log)
    leaves = [*filler(INDEX), logged, *filler(4)]
    log.accept(leaves, SCT_TIME + MMD + 1)
    (sct,) = embedded_scts(der(final))

    result = prove_embedded_sct(
        sct,
        der(final),
        der(ca),
        log.store,
        leaf_index=INDEX,
        audit_path=merkle.inclusion_path(INDEX, leaves),
        mmd_ms=MMD,
    )

    assert result.outcome is InclusionOutcome.PROVEN, result.reason
    assert result.leaf_hash == merkle.leaf_hash(logged)
    assert result.head_tree_size == len(leaves)
    assert result.log_id == log.log_id
    # Proven without an MMD too: a verifying path needs no deadline to mean something.
    again = prove_embedded_sct(
        sct,
        der(final),
        der(ca),
        log.store,
        leaf_index=INDEX,
        audit_path=merkle.inclusion_path(INDEX, leaves),
    )
    assert again.outcome is InclusionOutcome.PROVEN


def test_a_forged_audit_path_is_not_included_and_never_proven(tmp_path: Path) -> None:
    log = Log(tmp_path)
    final, ca, logged = issue(log)
    leaves = [*filler(INDEX), logged, *filler(4)]
    log.accept(leaves, SCT_TIME + MMD + 1)
    (sct,) = embedded_scts(der(final))
    genuine = merkle.inclusion_path(INDEX, leaves)
    forged = (bytes(32), *genuine[1:])

    result = prove_embedded_sct(
        sct, der(final), der(ca), log.store, leaf_index=INDEX, audit_path=forged, mmd_ms=MMD
    )
    assert result.outcome is InclusionOutcome.NOT_INCLUDED
    assert "not an absence claim" in result.reason

    # A path for the wrong index fails the same way; a failing path with no MMD is unknown, not absent.
    wrong = prove_embedded_sct(
        sct, der(final), der(ca), log.store, leaf_index=0, audit_path=genuine, mmd_ms=MMD
    )
    assert wrong.outcome is InclusionOutcome.NOT_INCLUDED
    no_mmd = prove_embedded_sct(
        sct, der(final), der(ca), log.store, leaf_index=INDEX, audit_path=forged
    )
    assert no_mmd.outcome is InclusionOutcome.UNKNOWN


def test_a_head_older_than_the_sct_is_head_too_old(tmp_path: Path) -> None:
    log = Log(tmp_path)
    final, ca, _ = issue(log)
    older = filler(6)
    log.accept(older, SCT_TIME - 1000)
    (sct,) = embedded_scts(der(final))

    result = prove_embedded_sct(
        sct,
        der(final),
        der(ca),
        log.store,
        leaf_index=2,
        audit_path=merkle.inclusion_path(2, older),
        mmd_ms=MMD,
    )

    assert result.outcome is InclusionOutcome.HEAD_TOO_OLD
    assert result.head_timestamp == SCT_TIME - 1000


def test_no_accepted_head_or_no_path_is_unknown(tmp_path: Path) -> None:
    log = Log(tmp_path)
    final, ca, logged = issue(log)
    (sct,) = embedded_scts(der(final))

    nothing = prove_embedded_sct(
        sct, der(final), der(ca), log.store, leaf_index=0, audit_path=(), mmd_ms=MMD
    )
    assert nothing.outcome is InclusionOutcome.UNKNOWN

    log.accept([logged], SCT_TIME + MMD)
    no_path = prove_embedded_sct(
        sct, der(final), der(ca), log.store, leaf_index=None, audit_path=None, mmd_ms=MMD
    )
    assert no_path.outcome is InclusionOutcome.UNKNOWN
    assert no_path.leaf_hash == merkle.leaf_hash(logged)

    # An SCT that is not embedded in this certificate is never checked against it.
    other_final, _, _ = issue(log)
    (other_sct,) = embedded_scts(der(other_final))
    stranger = prove_embedded_sct(
        other_sct, der(final), der(ca), log.store, leaf_index=0, audit_path=(), mmd_ms=MMD
    )
    assert stranger.outcome is InclusionOutcome.UNKNOWN
