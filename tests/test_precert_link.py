"""`cl.precert-link`: a final certificate is related to its precert entry by the reconstructed TBS (RFC6962§3.2¶9).

RFC9162§7.1.2¶1: "All included SCTs and inclusion proofs MUST be for a precertificate that corresponds to this
certificate." The logged leaves here are built the way a log builds them (RFC6962§3.4¶4-5), from a precertificate
whose TBS is the final certificate's without the SCT extension and with the poison extension removed, and whose
`issuer_key_hash` is the final CA's key (RFC6962§3.2¶8) - also when a Precertificate Signing Certificate signed it.
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass

from conftest import make_ca
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier
from ctspy import certscan
from ctspy.entry import MerkleTreeLeaf, PrecertEntry, TimestampedEntry, X509Entry

from certledger.precertlink import LinkProof, link_precerts, reconstruct

SCT_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
POISON_OID = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.3")
PSC_EKU = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.4")
NOT_BEFORE = datetime.datetime(2026, 11, 1, tzinfo=datetime.UTC)
LOG_ID = b"\x11" * 32


@dataclass(frozen=True)
class Leaf:
    log_id: bytes
    index: int
    leaf: bytes


def der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def spki_hash(cert: x509.Certificate) -> bytes:
    return hashlib.sha256(
        cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).digest()


def build(
    signer: ec.EllipticCurvePrivateKey,
    issuer: x509.Name,
    key: ec.EllipticCurvePrivateKey,
    serial: int,
    extra: list[tuple[x509.ExtensionType, bool]],
    host: str = "host.test",
) -> x509.Certificate:
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, host)]))
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=90))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
    )
    for extension, critical in extra:
        builder = builder.add_extension(extension, critical=critical)
    return builder.sign(signer, hashes.SHA256())


def make_psc(
    ca_key: ec.EllipticCurvePrivateKey, ca: x509.Certificate
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    """A Precertificate Signing Certificate: CA:true, EKU 1.3.6.1.4.1.11129.2.4.4 (RFC6962§3.1¶2)."""
    key = ec.generate_private_key(ec.SECP256R1())
    cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "test PSC")]))
        .issuer_name(ca.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(x509.ExtendedKeyUsage([PSC_EKU]), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, cert


def sct_ext() -> x509.UnrecognizedExtension:
    # extnValue's inner OCTET STRING around an (unsigned) one-item SCT list; the link never reads it.
    body = b"\x00\x03\x00\x01\x00"
    return x509.UnrecognizedExtension(SCT_OID, b"\x04" + bytes([len(body)]) + body)


def precert_leaf(tbs: bytes, issuer_key_hash: bytes, timestamp: int = 1_790_000_000_000) -> bytes:
    entry = TimestampedEntry(timestamp, PrecertEntry(issuer_key_hash, tbs), b"")
    return b"\x00\x00" + entry.transcript()


def issued_pair(
    *, via_psc: bool = False
) -> tuple[x509.Certificate, x509.Certificate, x509.Certificate | None, bytes]:
    """(final certificate, final CA, PSC or None, the leaf a log stored for its precertificate)."""
    ca_key, ca = make_ca()
    key = ec.generate_private_key(ec.SECP256R1())
    serial = x509.random_serial_number()
    final = build(ca_key, ca.subject, key, serial, [(sct_ext(), False)])
    psc: x509.Certificate | None = None
    if via_psc:
        psc_key, psc = make_psc(ca_key, ca)
        precert = build(
            psc_key,
            psc.subject,
            key,
            serial,
            [(x509.UnrecognizedExtension(POISON_OID, b"\x05\x00"), True)],
        )
    else:
        precert = build(
            ca_key,
            ca.subject,
            key,
            serial,
            [(x509.UnrecognizedExtension(POISON_OID, b"\x05\x00"), True)],
        )
    logged_tbs = certscan.precert_tbs(der(precert))
    if via_psc:
        # RFC6962§3.2¶9: the log's TBS has its issuer changed to the final CA's. Swap the issuer Name octets.
        logged_tbs = logged_tbs.replace(
            certscan.issuer_name(der(precert)), certscan.issuer_name(der(final))
        )
        logged_tbs = _relength(logged_tbs)
    return final, ca, psc, precert_leaf(logged_tbs, spki_hash(ca))


def _relength(tbs: bytes) -> bytes:
    """Re-encode the outer SEQUENCE length after an issuer swap of a different size."""
    first = tbs[1]
    header = 2 if first < 0x80 else 2 + (first & 0x7F)
    body = tbs[header:]
    size = len(body)
    if size < 0x80:
        length = bytes([size])
    else:
        octets = size.to_bytes((size.bit_length() + 7) // 8, "big")
        length = bytes([0x80 | len(octets)]) + octets
    return b"\x30" + length + body


def test_a_final_certificate_links_to_its_precert_by_reconstructed_tbs() -> None:
    final, ca, _, logged = issued_pair()
    other_final, other_ca, _, other_logged = issued_pair()
    x509_leaf = b"\x00\x00" + TimestampedEntry(1, X509Entry(der(final)), b"").transcript()
    leaves = [
        Leaf(LOG_ID, 0, other_logged),
        Leaf(LOG_ID, 1, x509_leaf),
        Leaf(LOG_ID, 2, logged),
        Leaf(LOG_ID, 3, b"\x01\x00opaque"),
    ]

    report = link_precerts(der(final), der(ca), leaves)

    assert report.reason is None
    assert report.reconstruction.had_sct_extension
    assert [(link.log_id, link.index) for link in report.links] == [(LOG_ID, 2)]
    link = report.links[0]
    assert link.proof is LinkProof.RECONSTRUCTED_TBS_AND_ISSUER_KEY
    assert link.leaf_sha256 == MerkleTreeLeaf.parse(logged).leaf_hash()
    assert link.issuer_key_hash == spki_hash(ca)
    assert link.final_sha256 == hashlib.sha256(der(final)).digest()
    assert (
        report.unreadable_leaves == 1
    )  # the v2-or-garbage leaf is counted, not called a non-match
    assert report.issuer_key_mismatch == ()
    # The other certificate links to its own precert only: a relation, never a merge.
    other = link_precerts(der(other_final), der(other_ca), leaves)
    assert [link.index for link in other.links] == [0]


def test_a_final_certificate_whose_tbs_differs_by_one_extension_does_not_link() -> None:
    ca_key, ca = make_ca()
    key = ec.generate_private_key(ec.SECP256R1())
    serial = x509.random_serial_number()
    final = build(ca_key, ca.subject, key, serial, [(sct_ext(), False)])
    # The CA's precert carried one more extension than the certificate it then issued.
    precert = build(
        ca_key,
        ca.subject,
        key,
        serial,
        [
            (x509.UnrecognizedExtension(POISON_OID, b"\x05\x00"), True),
            (x509.OCSPNoCheck(), False),
        ],
    )
    logged = precert_leaf(certscan.precert_tbs(der(precert)), spki_hash(ca))

    report = link_precerts(der(final), der(ca), [Leaf(LOG_ID, 0, logged)])

    assert report.reason is None
    assert report.links == ()
    assert report.issuer_key_mismatch == ()


def test_the_psc_case_links_under_the_final_ca_key_and_refuses_the_psc_as_issuer() -> None:
    final, ca, psc, logged = issued_pair(via_psc=True)
    assert psc is not None

    linked = link_precerts(der(final), der(ca), [Leaf(LOG_ID, 7, logged)])
    assert [link.index for link in linked.links] == [7]

    refused = link_precerts(der(final), der(psc), [Leaf(LOG_ID, 7, logged)])
    assert refused.links == ()
    assert refused.reason is not None
    assert "Precertificate Signing Certificate" in refused.reason


def test_a_matching_tbs_under_another_issuer_key_is_a_finding_not_a_link() -> None:
    final, ca, _, _ = issued_pair()
    _, stranger = make_ca()
    rebuilt = reconstruct(der(final), der(ca))
    assert rebuilt.tbs_certificate is not None
    logged = precert_leaf(rebuilt.tbs_certificate, spki_hash(stranger))

    report = link_precerts(der(final), der(ca), [Leaf(LOG_ID, 4, logged)])

    assert report.links == ()
    assert report.issuer_key_mismatch == ((LOG_ID, 4),)


def test_an_unreadable_final_certificate_is_a_reason_not_an_exception() -> None:
    _, ca = make_ca()
    report = link_precerts(b"\x30\x03\x02\x01\x00", der(ca), [])
    assert report.links == ()
    assert report.reason is not None
