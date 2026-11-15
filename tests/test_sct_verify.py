"""`cl.sct-verify`, `cl.sct-issuer-by-signature`, `cl.sct-rsa`: embedded SCTs judged against pinned log keys.

Offline: every log, CA and certificate here is generated per test, and every SCT is signed by a throwaway key.
The helpers are reused by `test_ocsp_sct.py`.
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass
from pathlib import Path

import pytest
from _support import write_pins
from conftest import make_ca
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.x509.oid import NameOID
from ctspy import certscan
from ctspy import sct as ctsct
from ctspy.ecdsa import EcdsaKey
from ctspy.entry import PrecertEntry, TimestampedEntry

from certledger.keys import KeyRing, LogPin, PinProblem
from certledger.sctverify import (
    REFUTED,
    UNDECIDED,
    VERIFIED,
    choose_issuer,
    verify_embedded,
)

SCT_OID = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
TIMESTAMP = 1_763_000_000_000
NOT_BEFORE = datetime.datetime(2026, 11, 1, tzinfo=datetime.UTC)


@dataclass(frozen=True)
class Log:
    """A throwaway CT log: its private key, DER SPKI and v1 log ID (RFC 6962 section 3.2 paragraph 7)."""

    private: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey
    spki: bytes
    log_id: bytes

    @property
    def algorithm(self) -> int:
        return 3 if isinstance(self.private, ec.EllipticCurvePrivateKey) else 1


def ec_log() -> Log:
    return _log(ec.generate_private_key(ec.SECP256R1()))


def rsa_log(bits: int = 2048) -> Log:
    return _log(rsa.generate_private_key(public_exponent=65537, key_size=bits))


def _log(private: ec.EllipticCurvePrivateKey | rsa.RSAPrivateKey) -> Log:
    spki = private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return Log(private, spki, hashlib.sha256(spki).digest())


def _len2(data: bytes) -> bytes:
    return len(data).to_bytes(2, "big") + data


def der_length(size: int) -> bytes:
    if size < 0x80:
        return bytes([size])
    octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + der_length(len(content)) + content


def sign_sct(
    log: Log,
    entry: TimestampedEntry,
    *,
    signer: Log | None = None,
    algorithm: int | None = None,
) -> bytes:
    """A serialized v1 SCT by `log` over `entry` (RFC 6962 section 3.2 paragraph 10).

    `signer` signs in `log`'s name (a forgery); `algorithm` overrides the declared signature octet.
    """
    message = (
        b"\x00\x00" + entry.transcript()
    )  # sct_version v1, signature_type certificate_timestamp
    key = (signer or log).private
    if isinstance(key, ec.EllipticCurvePrivateKey):
        signature = key.sign(message, ec.ECDSA(hashes.SHA256()))
    else:
        signature = key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    declared = log.algorithm if algorithm is None else algorithm
    return (
        b"\x00"
        + log.log_id
        + entry.timestamp.to_bytes(8, "big")
        + _len2(entry.extensions)
        + bytes([4, declared])
        + _len2(signature)
    )


def sct_list(*scts: bytes) -> bytes:
    """A `SignedCertificateTimestampList` (RFC 6962 section 3.3 paragraphs 6-7)."""
    return _len2(b"".join(_len2(item) for item in scts))


def spki_of(cert: x509.Certificate) -> bytes:
    return cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _build_leaf(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    key: ec.EllipticCurvePrivateKey,
    serial: int,
    sct_value: bytes,
) -> x509.Certificate:
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "host.test")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("host.test")]), critical=False)
        .add_extension(x509.UnrecognizedExtension(SCT_OID, sct_value), critical=False)
        .sign(ca_key, hashes.SHA256())
    )


def leaf_with_scts(
    ca_key: ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    make_scts: list[tuple[Log, dict[str, object]]],
) -> x509.Certificate:
    """A leaf whose embedded SCTs were signed over its reconstructed precertificate entry.

    The TBS a log signs is the final TBS with the SCT extension deleted (RFC 6962 section 3.2 paragraph 9),
    which does not depend on the SCT bytes, so a placeholder build gives it and the final build must agree.
    """
    key = ec.generate_private_key(ec.SECP256R1())
    serial = x509.random_serial_number()
    placeholder = _build_leaf(ca_key, ca_cert, key, serial, tlv(0x04, sct_list(b"\x00")))
    tbs = certscan.tbs_without_sct(placeholder.public_bytes(serialization.Encoding.DER))
    entry = TimestampedEntry(
        TIMESTAMP, PrecertEntry(hashlib.sha256(spki_of(ca_cert)).digest(), tbs), b""
    )
    scts = [sign_sct(log, entry, **options) for log, options in make_scts]  # type: ignore[arg-type]
    final = _build_leaf(ca_key, ca_cert, key, serial, tlv(0x04, sct_list(*scts)))
    assert certscan.tbs_without_sct(final.public_bytes(serialization.Encoding.DER)) == tbs
    return final


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def ring_of(*logs: Log) -> KeyRing:
    """A ring built in code, which skips the loader's checks: used to show a short RSA key is refused anyway."""
    return KeyRing(
        pins=tuple(
            LogPin(
                log_id=log.log_id,
                description=f"test log {index}",
                origin=f"https://log{index}.test/",
                key_der=log.spki,
                added=datetime.date(2026, 11, 14),
                source="tests/test_sct_verify.py",
                decided_by="test",
                reviewed_by="test",
            )
            for index, log in enumerate(logs)
        ),
        source="<test>",
    )


def test_an_embedded_sct_verifies_against_a_pinned_log_and_an_unpinned_one_is_undecided() -> None:
    """RFC 9162 section 8.1.3 paragraph 1 (validate before use) and paragraph 3 (no parameters, no validation).

    A pinned log's SCT verifies over the rebuilt precertificate entry (RFC 6962 section 3.3 paragraph 4); an
    unpinned log's is `undecided`, never `refuted`; an SCT naming the pinned log but signed by another key is
    `refuted`. ctspy's own `verify_embedded` agrees wherever it answers.
    """
    ca_key, ca_cert = make_ca()
    pinned, unpinned, forger = ec_log(), ec_log(), ec_log()
    leaf = leaf_with_scts(
        ca_key, ca_cert, [(pinned, {}), (unpinned, {}), (pinned, {"signer": forger})]
    )
    chain = [der(leaf), der(ca_cert)]
    report = verify_embedded(chain, ring_of(pinned))
    assert report.readable
    assert report.issuer.position == 1
    assert [item.verdict for item in report.scts] == [VERIFIED, UNDECIDED, REFUTED]
    assert report.scts[0].entry_type == "precert_entry"
    assert report.scts[0].log == "test log 0"
    assert report.scts[1].log_id == unpinned.log_id.hex()
    assert "8.1.3" in report.scts[1].reason

    theirs = ctsct.verify_embedded(chain, {pinned.log_id: EcdsaKey.from_spki(pinned.spki)})
    assert [item.verified for item in theirs] == [True, None, False]


def test_a_leaf_without_the_extension_has_no_scts_and_an_unreadable_one_is_not_none() -> None:
    """ "No SCTs" and "could not read the SCTs" are different answers (trust model: unknown is not absent)."""
    ca_key, ca_cert = make_ca()
    plain = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "plain.test")]))
        .issuer_name(ca_cert.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(7)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=1))
        .sign(ca_key, hashes.SHA256())
    )
    report = verify_embedded([der(plain), der(ca_cert)], ring_of())
    assert report.readable
    assert report.scts == ()

    broken = _build_leaf(
        ca_key, ca_cert, ec.generate_private_key(ec.SECP256R1()), 8, tlv(0x04, b"\x00\x05ab")
    )
    report = verify_embedded([der(broken), der(ca_cert)], ring_of())
    assert not report.readable
    assert report.detail is not None
    assert "cannot be read" in report.detail


def test_a_misordered_chain_is_undecided_not_refuted() -> None:
    """RFC 6962 section 3.2 paragraph 8 / RFC 9162 section 4.7 paragraph 4: the issuer is whoever signed the leaf.

    RFC 9846 section 4.5.1 paragraph 7 makes chain order a SHOULD, and paragraph 8 asks receivers to handle
    arbitrary orderings. So: an unrelated certificate in position 1 does not stop the issuer being found in
    position 2; a CA with the right *name* but a different key, in place of the issuer, is not the issuer, and
    the SCT is `undecided`, not `refuted` (ctspy, which matches on name octets only, calls that one False); and a
    leaf alone is `undecided`.
    """
    ca_key, ca_cert = make_ca()
    log = ec_log()
    leaf = leaf_with_scts(ca_key, ca_cert, [(log, {})])
    ring = ring_of(log)
    _, stranger = (
        make_ca()
    )  # same subject name as ca_cert, a different key: make_ca names every CA alike

    shuffled = verify_embedded([der(leaf), der(stranger), der(ca_cert)], ring)
    assert shuffled.issuer.position == 2
    assert [item.verdict for item in shuffled.scts] == [VERIFIED]

    impostor = [der(leaf), der(stranger)]
    report = verify_embedded(impostor, ring)
    assert not report.issuer.identified
    assert "did not sign the leaf" in report.issuer.reason
    assert [item.verdict for item in report.scts] == [UNDECIDED]
    theirs = ctsct.verify_embedded(impostor, {log.log_id: EcdsaKey.from_spki(log.spki)})
    assert [item.verified for item in theirs] == [False]  # the difference this row exists for

    alone = verify_embedded([der(leaf)], ring)
    assert [item.verdict for item in alone.scts] == [UNDECIDED]
    assert choose_issuer([]).position is None


def test_an_rsa_log_sct_verifies_against_a_pin_loaded_from_toml(tmp_path: Path) -> None:
    """RFC 6962 section 2.1.4 paragraph 1: a log signs with P-256 or RSASSA-PKCS1-v1_5 SHA-256 (>= 2048 bits).

    The RSA log's key is pinned in a TOML file and loaded by `KeyRing.load` (the v1 log_id checked as SHA-256 over
    the DER SPKI, RFC 6962 section 3.2 paragraph 7). The RSA SCT verifies through `ctspy.loglist.
    verify_pkcs1_sha256`; one forged by another RSA key is refuted; one declaring ECDSA in the RSA log's name is
    refuted (the pinned key cannot have made it); an algorithm this module does not verify is undecided. A 1024-bit
    RSA pin is refused by the loader, and a ring built in code around one still leaves its SCT undecided.
    """
    ca_key, ca_cert = make_ca()
    log, forger, small = rsa_log(), rsa_log(), rsa_log(1024)
    leaf = leaf_with_scts(
        ca_key,
        ca_cert,
        [
            (log, {}),
            (log, {"signer": forger}),
            (log, {"algorithm": 3}),
            (log, {"algorithm": 2}),
            (small, {}),
        ],
    )
    ring = KeyRing.load(write_pins(tmp_path, [("rsa log", "https://rsa.test/", log.spki)]))
    assert ring.for_origin("https://rsa.test/").key_type == "rsa"
    report = verify_embedded([der(leaf), der(ca_cert)], ring)
    verdicts = [item.verdict for item in report.scts]
    assert verdicts == [VERIFIED, REFUTED, REFUTED, UNDECIDED, UNDECIDED]
    assert "rsa" in report.scts[0].reason
    assert report.scts[0].log == "rsa log"
    assert "not pinned" in report.scts[4].reason

    with pytest.raises(PinProblem, match="2048"):
        KeyRing.load(write_pins(tmp_path / "small", [("small", "https://small.test/", small.spki)]))
    built = verify_embedded([der(leaf), der(ca_cert)], ring_of(small))
    assert built.scts[4].verdict == UNDECIDED
    assert "2048" in built.scts[4].reason
