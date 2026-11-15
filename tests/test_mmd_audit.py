"""`cl.mmd-audit`: an SCT's merge promise audited against accepted heads (RFC9162§8.3¶3, ¶7; §11.3¶2; RFC6962§5.4¶3).

The log is synthetic and offline: an ephemeral key pinned in a ring, leaves built as RFC6962§3.4¶4-5 defines
them, heads signed by `sign_v1_head` and accepted into a `HeadStore`, audit paths from `ctspy.merkle`. The SCT
embedded in the final certificate is signed over the reconstructed precert entry (RFC6962§3.2¶9-10).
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
from certledger.logparams import LogParameters
from certledger.mmdaudit import MmdOutcome, ProofAttempt, audit_mmd
from certledger.sctinclusion import InclusionOutcome, embedded_scts

ORIGIN = "https://ct.test.local/"
SCT_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
NOT_BEFORE = datetime.datetime(2026, 11, 1, tzinfo=datetime.UTC)
SCT_TIME = 1_790_000_000_000
MMD_MS = 24 * 3600 * 1000
INDEX = 5


def _len2(data: bytes) -> bytes:
    return len(data).to_bytes(2, "big") + data


def _octet_string(data: bytes) -> bytes:
    size = len(data)
    if size < 0x80:
        return b"\x04" + bytes([size]) + data
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return b"\x04" + bytes([0x80 | len(octets)]) + octets + data


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


class Log:
    """A synthetic v1 log with its key pinned, its parameters recorded and a store accepting its heads."""

    def __init__(self, tmp_path: Path, *, mmd: datetime.timedelta | None) -> None:
        self.private, self.spki, self.log_id = ephemeral_log()
        self.ring = KeyRing.load(write_pins(tmp_path, [("Test Log", ORIGIN, self.spki)]))
        self.store = HeadStore()
        self.params = LogParameters(origin=ORIGIN, log_id=self.log_id, mmd=mmd)

    def sct_for(self, entry: TimestampedEntry, signer: ec.EllipticCurvePrivateKey) -> bytes:
        signature = signer.sign(b"\x00\x00" + entry.transcript(), ec.ECDSA(hashes.SHA256()))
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
        self.store.accept(sth, self.ring, origin=ORIGIN, receipt=a_receipt("p-sth"))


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


def issue(log: Log, signer: ec.EllipticCurvePrivateKey | None = None) -> tuple[bytes, bytes, bytes]:
    """(final DER with one embedded SCT naming `log`, issuer DER, the leaf the log would store)."""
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
    sct = log.sct_for(entry, signer or log.private)
    final = _final(ca_key, ca, key, serial, _len2(_len2(sct)))
    return der(final), der(ca), b"\x00\x00" + entry.transcript()


def filler(count: int, start: int = 0) -> list[bytes]:
    return [
        b"\x00\x00"
        + TimestampedEntry(SCT_TIME - 1, X509Entry(bytes([0x30, start + i])), b"").transcript()
        for i in range(count)
    ]


def attempt(index: int, path: tuple[bytes, ...] | list[bytes]) -> ProofAttempt:
    return ProofAttempt(leaf_index=index, audit_path=tuple(path), receipt=a_receipt("p-proof"))


MMD = datetime.timedelta(milliseconds=MMD_MS)


def test_an_sct_unincorporated_after_mmd_is_a_violation_with_proof(tmp_path: Path) -> None:
    log = Log(tmp_path, mmd=MMD)
    final, issuer, _ = issue(log)
    # RFC9162§8.3¶7: a head dated after SCT timestamp + MMD that does not contain the SCT's leaf.
    leaves = filler(10)
    log.accept(leaves, SCT_TIME + MMD_MS + 1)
    (sct,) = embedded_scts(final)
    offered = attempt(INDEX, merkle.inclusion_path(INDEX, leaves))

    audit = audit_mmd(sct, final, issuer, log.ring, log.params, log.store, offered)

    assert audit.outcome is MmdOutcome.VIOLATION, audit.reason
    evidence = audit.evidence
    assert evidence is not None
    # The proof is the signed objects, kept whole (RFC9162§8.3¶5): the stored octets the SCT came in, the
    # accepted head with its fetch receipt, the proof attempt with its receipt, and the inclusion result.
    assert evidence.final_der == final
    assert evidence.issuer_der == issuer
    assert embedded_scts(evidence.final_der)[evidence.sct_position] == sct
    assert evidence.sct_verdict.verdict == "verified"
    assert evidence.head == log.store.current(log.log_id)
    assert evidence.head.receipt.path_id == "p-sth"
    assert evidence.head.timestamp >= sct.timestamp + MMD_MS
    assert evidence.attempt is offered
    assert evidence.attempt.receipt.path_id == "p-proof"
    assert evidence.inclusion.outcome is InclusionOutcome.NOT_INCLUDED
    assert "RFC9162§8.3¶7" in evidence.summary()


def test_an_incorporated_sct_is_incorporated(tmp_path: Path) -> None:
    log = Log(tmp_path, mmd=MMD)
    final, issuer, logged = issue(log)
    leaves = [*filler(INDEX), logged, *filler(4, start=INDEX)]
    log.accept(leaves, SCT_TIME + MMD_MS + 1)
    (sct,) = embedded_scts(final)

    audit = audit_mmd(
        sct,
        final,
        issuer,
        log.ring,
        log.params,
        log.store,
        attempt(INDEX, merkle.inclusion_path(INDEX, leaves)),
    )
    assert audit.outcome is MmdOutcome.INCORPORATED, audit.reason
    assert audit.evidence is None


def test_a_forged_sct_never_gives_a_violation(tmp_path: Path) -> None:
    log = Log(tmp_path, mmd=MMD)
    impostor = ec.generate_private_key(ec.SECP256R1())
    final, issuer, _ = issue(log, signer=impostor)
    leaves = filler(10)
    log.accept(leaves, SCT_TIME + MMD_MS + 1)
    (sct,) = embedded_scts(final)

    audit = audit_mmd(
        sct,
        final,
        issuer,
        log.ring,
        log.params,
        log.store,
        attempt(INDEX, merkle.inclusion_path(INDEX, leaves)),
    )
    assert audit.outcome is MmdOutcome.NOT_GENUINE, audit.reason
    assert audit.evidence is None


def test_an_unpinned_log_is_unknown(tmp_path: Path) -> None:
    log = Log(tmp_path / "a", mmd=MMD)
    final, issuer, _ = issue(log)
    other = KeyRing.load(write_pins(tmp_path / "b", [("Other", ORIGIN, ephemeral_log()[1])]))
    (sct,) = embedded_scts(final)
    audit = audit_mmd(sct, final, issuer, other, log.params, log.store, None)
    assert audit.outcome is MmdOutcome.UNKNOWN
    assert "not pinned" in audit.reason


def test_a_head_inside_the_mmd_window_is_pending(tmp_path: Path) -> None:
    log = Log(tmp_path, mmd=MMD)
    final, issuer, _ = issue(log)
    leaves = filler(10)
    log.accept(leaves, SCT_TIME + MMD_MS - 1)
    (sct,) = embedded_scts(final)

    offered = audit_mmd(
        sct,
        final,
        issuer,
        log.ring,
        log.params,
        log.store,
        attempt(INDEX, merkle.inclusion_path(INDEX, leaves)),
    )
    assert offered.outcome is MmdOutcome.PENDING, offered.reason
    # Nothing was owed yet, with or without a proof on hand.
    unoffered = audit_mmd(sct, final, issuer, log.ring, log.params, log.store, None)
    assert unoffered.outcome is MmdOutcome.PENDING


def test_no_mmd_is_unknown(tmp_path: Path) -> None:
    log = Log(tmp_path, mmd=None)
    final, issuer, _ = issue(log)
    leaves = filler(10)
    log.accept(leaves, SCT_TIME + 10 * MMD_MS)
    (sct,) = embedded_scts(final)

    audit = audit_mmd(
        sct,
        final,
        issuer,
        log.ring,
        log.params,
        log.store,
        attempt(INDEX, merkle.inclusion_path(INDEX, leaves)),
    )
    assert audit.outcome is MmdOutcome.UNKNOWN
    assert "no MMD" in audit.reason


def test_no_head_no_path_or_an_index_outside_the_tree_is_unknown(tmp_path: Path) -> None:
    log = Log(tmp_path, mmd=MMD)
    final, issuer, _ = issue(log)
    (sct,) = embedded_scts(final)
    no_head = audit_mmd(sct, final, issuer, log.ring, log.params, log.store, None)
    assert no_head.outcome is MmdOutcome.UNKNOWN

    leaves = filler(10)
    log.accept(leaves, SCT_TIME + MMD_MS + 1)
    no_path = audit_mmd(sct, final, issuer, log.ring, log.params, log.store, None)
    assert no_path.outcome is MmdOutcome.UNKNOWN

    beyond = audit_mmd(
        sct,
        final,
        issuer,
        log.ring,
        log.params,
        log.store,
        attempt(len(leaves) + 3, merkle.inclusion_path(INDEX, leaves)),
    )
    assert beyond.outcome is MmdOutcome.UNKNOWN, beyond.reason
