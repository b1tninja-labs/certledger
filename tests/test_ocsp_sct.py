"""`cl.ocsp-sct`: SCTs in a stapled OCSP response, read per SingleResponse and credited only by certID.

The responses are built by `cryptography`'s OCSP builder, which computes each certID independently of the code
under test. That builder cannot write `singleExtensions`, so `staple` splices the SCT extension into each
SingleResponse (RFC 6960 section 4.2.1 paragraph 15) and re-signs the ResponseData with the responder key; the
result is checked to load in `cryptography` with the extension where RFC 6962 section 3.3 paragraph 1 puts it.
"""

from __future__ import annotations

import datetime
from collections.abc import Sequence

from asn1core import decode
from conftest import make_ca, make_leaf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509 import ocsp
from ctspy.entry import TimestampedEntry, X509Entry
from test_sct_verify import (
    TIMESTAMP,
    Log,
    der,
    ec_log,
    leaf_with_scts,
    ring_of,
    sct_list,
    sign_sct,
    tlv,
)

from certledger.ocspsct import read_stapled_scts
from certledger.sctverify import REFUTED, UNDECIDED, VERIFIED

SCT_OCSP_OID = bytes.fromhex("060a2b06010401d679020405")  # 1.3.6.1.4.1.11129.2.4.5, tag and length
_DER = serialization.Encoding.DER
# RFC 6960 section 4.1.1 paragraph 19: the certID hash; responders commonly use SHA-1 here.
SHA1 = hashes.SHA1()  # noqa: S303
THIS_UPDATE = datetime.datetime(2026, 11, 13, tzinfo=datetime.UTC)


def x509_sct(log: Log, cert: x509.Certificate, **options: object) -> bytes:
    """An SCT over the certificate itself (`x509_entry`, RFC 6962 section 3.2 paragraph 15)."""
    entry = TimestampedEntry(TIMESTAMP, X509Entry(der(cert)), b"")
    return sign_sct(log, entry, **options)  # type: ignore[arg-type]


def sct_extension(*scts: bytes) -> bytes:
    """Extension { extnID 1.3.6.1.4.1.11129.2.4.5, extnValue OCTET STRING { OCTET STRING { list } } }."""
    return tlv(0x30, SCT_OCSP_OID + tlv(0x04, tlv(0x04, sct_list(*scts))))


def single_response(
    cert: x509.Certificate,
    issuer: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    algorithm: hashes.HashAlgorithm,
) -> bytes:
    """The DER SingleResponse `cryptography` writes for `cert`, certID and all."""
    built = (
        ocsp.OCSPResponseBuilder()
        .add_response(
            cert, issuer, algorithm, ocsp.OCSPCertStatus.GOOD, THIS_UPDATE, None, None, None
        )
        .responder_id(ocsp.OCSPResponderEncoding.HASH, issuer)
        .sign(issuer_key, hashes.SHA256())
    )
    top, _ = decode(built.public_bytes(_DER), der=True)
    basic, _ = decode(top.children[1].children[0].children[1].content(), der=True)
    response_data = basic.children[0]
    return bytes(response_data.children[2].children[0].raw)


def staple(
    singles: Sequence[tuple[bytes, Sequence[bytes]]],
    issuer: x509.Certificate,
    issuer_key: ec.EllipticCurvePrivateKey,
    response_extensions: Sequence[bytes] = (),
) -> bytes:
    """An OCSPResponse holding `singles`, each with its SCTs in singleExtensions, signed by `issuer_key`."""
    rebuilt = []
    for raw, scts in singles:
        node, _ = decode(raw, der=True)
        body = b"".join(child.raw for child in node.children)
        if scts:
            body += tlv(0xA1, tlv(0x30, sct_extension(*scts)))
        rebuilt.append(tlv(0x30, body))
    key_hash = x509.SubjectKeyIdentifier.from_public_key(issuer.public_key()).digest
    response_data = (
        tlv(0xA2, tlv(0x04, key_hash))
        + tlv(0x18, b"20261113000000Z")
        + tlv(0x30, b"".join(rebuilt))
    )
    if response_extensions:
        response_data += tlv(0xA1, tlv(0x30, b"".join(response_extensions)))
    response_data = tlv(0x30, response_data)
    signature = issuer_key.sign(response_data, ec.ECDSA(hashes.SHA256()))
    ecdsa_sha256 = tlv(0x30, bytes.fromhex("06082a8648ce3d040302"))
    basic = tlv(0x30, response_data + ecdsa_sha256 + tlv(0x03, b"\x00" + signature))
    basic_oid = bytes.fromhex("06092b0601050507300101")
    document = tlv(0x30, tlv(0x0A, b"\x00") + tlv(0xA0, tlv(0x30, basic_oid + tlv(0x04, basic))))
    loaded = ocsp.load_der_ocsp_response(document)  # an independent reader accepts it
    issuer_key.public_key().verify(
        loaded.signature, loaded.tbs_response_bytes, ec.ECDSA(hashes.SHA256())
    )
    return document


def test_scts_in_a_stapled_response_for_another_cert_id_are_refused() -> None:
    """RFC 9162 section 7.1.1 paragraph 1: SCTs in a SingleResponse are for the certificate its certID names.

    One response, two SingleResponses: one for `mine` with no SCTs, one for `theirs` carrying SCTs that are
    genuinely valid for `mine`. Read for `mine`, the SCTs are refused and counted, not verified and not credited;
    read for `theirs`, the same SCTs are judged and refuted, because they are not over `theirs`.
    """
    ca_key, ca_cert = make_ca()
    _, mine = make_leaf(ca_key, ca_cert, "mine.test")
    _, theirs = make_leaf(ca_key, ca_cert, "theirs.test")
    log = ec_log()
    for_mine = x509_sct(log, mine)
    response = staple(
        [
            (single_response(mine, ca_cert, ca_key, SHA1), []),
            (single_response(theirs, ca_cert, ca_key, SHA1), [for_mine]),
        ],
        ca_cert,
        ca_key,
    )
    ring = ring_of(log)

    report = read_stapled_scts(response, der(mine), der(ca_cert), ring)
    assert report.status == "read", report.detail
    assert [r.cert_id for r in report.responses] == ["match", "other"]
    assert report.scts == ()
    assert report.refused_sct_count == 1
    assert "serial" in report.responses[1].reason

    other = read_stapled_scts(response, der(theirs), der(ca_cert), ring)
    assert [r.cert_id for r in other.responses] == ["other", "match"]
    assert [item.verdict for item in other.scts] == [REFUTED]

    alone = staple(
        [(single_response(theirs, ca_cert, ca_key, hashes.SHA256()), [for_mine])], ca_cert, ca_key
    )
    report = read_stapled_scts(alone, der(mine), der(ca_cert), ring)
    assert report.scts == ()
    assert report.refused_sct_count == 1


def test_scts_for_the_named_certificate_are_judged_over_its_x509_entry() -> None:
    """RFC 6962 section 3.2 paragraphs 10 and 15 (x509_entry) and section 3.3 paragraph 1 (the OCSP channel).

    Under a SHA-1 or a SHA-256 certID (RFC 6960 section 4.1.1 paragraphs 19-22): a pinned log's SCT verifies, an
    unpinned one is undecided, a forged one is refuted. A precertificate SCT stapled for the final certificate
    verifies over the rebuilt precert_entry (RFC 9162 section 7.1.1 paragraph 1).
    """
    ca_key, ca_cert = make_ca()
    _, cert = make_leaf(ca_key, ca_cert, "named.test")
    pinned, unpinned, forger = ec_log(), ec_log(), ec_log()
    scts = [x509_sct(pinned, cert), x509_sct(unpinned, cert), x509_sct(pinned, cert, signer=forger)]
    for algorithm in (SHA1, hashes.SHA256()):
        response = staple(
            [(single_response(cert, ca_cert, ca_key, algorithm), scts)], ca_cert, ca_key
        )
        report = read_stapled_scts(response, der(cert), der(ca_cert), ring_of(pinned))
        assert report.status == "read", report.detail
        assert [item.verdict for item in report.scts] == [VERIFIED, UNDECIDED, REFUTED]
        assert report.scts[0].entry_type == "x509_entry"

    embedded_log = ec_log()
    final = leaf_with_scts(ca_key, ca_cert, [(embedded_log, {})])
    from ctspy import certscan, sct

    precert_sct = certscan.embedded_sct_list(der(final))
    assert precert_sct is not None
    (only,) = sct.parse_list(precert_sct)
    raw = sct_list_item(precert_sct)
    response = staple(
        [(single_response(final, ca_cert, ca_key, hashes.SHA256()), [raw])], ca_cert, ca_key
    )
    report = read_stapled_scts(response, der(final), der(ca_cert), ring_of(embedded_log))
    assert [item.entry_type for item in report.scts] == ["precert_entry"]
    assert report.scts[0].timestamp == only.timestamp


def sct_list_item(serialized_list: bytes) -> bytes:
    """The first SerializedSCT of a SignedCertificateTimestampList."""
    length = int.from_bytes(serialized_list[2:4], "big")
    return serialized_list[4 : 4 + length]


def test_what_cannot_be_matched_or_read_is_not_credited() -> None:
    """An issuer that did not sign the certificate, an unsuccessful response, garbage, and response-level SCTs.

    responseExtensions name no certID, so SCTs there are counted as unbound and never judged (RFC 9162 section
    7.1.1 paragraph 1 binds SCTs to the SingleResponse that carries them).
    """
    ca_key, ca_cert = make_ca()
    _, other_ca = make_ca()
    _, cert = make_leaf(ca_key, ca_cert, "x.test")
    log = ec_log()
    ring = ring_of(log)
    good = staple([(single_response(cert, ca_cert, ca_key, hashes.SHA256()), [])], ca_cert, ca_key)

    wrong = read_stapled_scts(good, der(cert), der(other_ca), ring)
    assert wrong.status == "issuer_unconfirmed"

    unsuccessful = ocsp.OCSPResponseBuilder.build_unsuccessful(ocsp.OCSPResponseStatus.TRY_LATER)
    report = read_stapled_scts(unsuccessful.public_bytes(_DER), der(cert), der(ca_cert), ring)
    assert report.status == "not_successful"

    for junk in (b"", b"\x30\x00", good + b"\x00", good[:-3]):
        assert read_stapled_scts(junk, der(cert), der(ca_cert), ring).status == "unreadable"

    unbound = staple(
        [(single_response(cert, ca_cert, ca_key, hashes.SHA256()), [])],
        ca_cert,
        ca_key,
        response_extensions=[sct_extension(x509_sct(log, cert))],
    )
    report = read_stapled_scts(unbound, der(cert), der(ca_cert), ring)
    assert report.status == "read"
    assert report.unbound_sct_count == 1
    assert report.scts == ()
