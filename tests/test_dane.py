"""`cl.tlsa-match`: the pure RFC 6698 / RFC 7671 matcher, with no DNS and no path validation.

The oracle is `cryptography`: it builds a small chain (a root, an intermediate, a leaf) and hands back each
certificate's DER and its `SubjectPublicKeyInfo` through a different code path from `asn1core`, so the
expected digests are not computed by the code under test. The rules each test pins are named by their RFC
section in the docstrings; none of them is stated from memory (read through rfclib on 2026-11-13).
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certledger import dane
from certledger.dane import (
    MATCH_FULL,
    MATCH_SHA256,
    MATCH_SHA512,
    SELECTOR_CERT,
    SELECTOR_SPKI,
    USAGE_DANE_EE,
    USAGE_DANE_TA,
    USAGE_PKIX_EE,
    USAGE_PKIX_TA,
    Outcome,
    TlsaFormatError,
    TlsaRecord,
)

NOW = datetime.datetime(2026, 11, 13, tzinfo=datetime.UTC)


@dataclass(frozen=True)
class Presented:
    der: bytes
    spki: bytes


def _cert(
    subject: str, key: ec.EllipticCurvePrivateKey, issuer: str, signer: ec.EllipticCurvePrivateKey
) -> Presented:
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
    )
    cert = builder.sign(signer, hashes.SHA256())
    return Presented(
        cert.public_bytes(serialization.Encoding.DER),
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    )


@pytest.fixture(scope="module")
def chain() -> tuple[Presented, Presented, Presented]:
    """Leaf, intermediate, root: the order a server presents them (RFC 7671 section 5.2.2)."""
    root_key, mid_key, leaf_key = (ec.generate_private_key(ec.SECP256R1()) for _ in range(3))
    root = _cert("root.test", root_key, "root.test", root_key)
    mid = _cert("mid.test", mid_key, "root.test", root_key)
    leaf = _cert("host.test", leaf_key, "mid.test", mid_key)
    return leaf, mid, root


def record(usage: int, selector: int, matching: int, selected: bytes) -> TlsaRecord:
    if matching == MATCH_SHA256:
        data = hashlib.sha256(selected).digest()
    elif matching == MATCH_SHA512:
        data = hashlib.sha512(selected).digest()
    else:
        data = selected
    return TlsaRecord(usage, selector, matching, data)


def ders(chain: tuple[Presented, ...]) -> list[bytes]:
    return [item.der for item in chain]


@pytest.mark.parametrize("selector", [SELECTOR_CERT, SELECTOR_SPKI])
@pytest.mark.parametrize("matching", [MATCH_FULL, MATCH_SHA256, MATCH_SHA512])
def test_matching_types_and_selectors_over_a_presented_chain(
    chain: tuple[Presented, Presented, Presented], selector: int, matching: int
) -> None:
    """RFC 6698 sections 2.1.2 and 2.1.3: all six selector and matching-type combinations select correctly.

    Selector 0 is the whole certificate, selector 1 its SubjectPublicKeyInfo; matching type 0 compares the
    selected octets, 1 and 2 compare their SHA-256 and SHA-512 digests. The expected value is built from
    `cryptography`'s own DER and SPKI, and a certificate that is not the one the record names must not match.
    """
    leaf, mid, root = chain

    def pick(item: Presented) -> bytes:
        return item.der if selector == SELECTOR_CERT else item.spki

    result = dane.match_chain(
        [record(USAGE_DANE_EE, selector, matching, pick(leaf))], ders((leaf, mid, root))
    )
    assert result.outcome is Outcome.MATCH
    assert [position for _, position in result.matched] == [0]
    other = dane.match_chain(
        [record(USAGE_DANE_EE, selector, matching, pick(mid))], ders((leaf, mid, root))
    )
    assert other.outcome is Outcome.NO_MATCH, "usage 3 selects the end-entity certificate only"


def test_the_spki_selector_matches_a_renewed_certificate_but_the_full_selector_does_not() -> None:
    """Why DANE-EE SPKI SHA-256 survives renewal: a new certificate over the same key keeps the same SPKI."""
    signer = ec.generate_private_key(ec.SECP256R1())
    leaf_key = ec.generate_private_key(ec.SECP256R1())
    first = _cert("host.test", leaf_key, "ca.test", signer)
    renewed = _cert("host.test", leaf_key, "ca.test", signer)
    assert first.der != renewed.der
    assert first.spki == renewed.spki
    spki_record = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA256, first.spki)
    cert_record = record(USAGE_DANE_EE, SELECTOR_CERT, MATCH_SHA256, first.der)
    assert dane.match_chain([spki_record], [renewed.der]).outcome is Outcome.MATCH
    assert dane.match_chain([cert_record], [renewed.der]).outcome is Outcome.NO_MATCH


def test_end_entity_usages_look_only_at_position_zero_and_ta_usages_at_every_position(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    """RFC 6698 section 4.1 paragraph 9 for usages 1 and 3; sections 2.1.1 for 0 and 2, which name a CA in the path."""
    leaf, mid, root = chain
    presented = ders((leaf, mid, root))
    for usage in (USAGE_PKIX_EE, USAGE_DANE_EE):
        found = dane.match_chain([record(usage, SELECTOR_SPKI, MATCH_SHA256, root.spki)], presented)
        assert found.outcome is Outcome.NO_MATCH, usage
    for usage in (USAGE_PKIX_TA, USAGE_DANE_TA):
        found = dane.match_chain([record(usage, SELECTOR_SPKI, MATCH_SHA256, root.spki)], presented)
        assert [position for _, position in found.matched] == [2], usage
        both = dane.match_chain(
            [
                record(usage, SELECTOR_CERT, MATCH_FULL, mid.der),
                record(usage, SELECTOR_SPKI, MATCH_SHA512, leaf.spki),
            ],
            presented,
        )
        assert sorted(position for _, position in both.matched) == [0, 1], (
            "every position is reported, including 0: whether a leaf may be a TA is the path builder's call"
        )


@pytest.mark.parametrize(
    ("bad", "why"),
    [
        (TlsaRecord(4, 0, 1, bytes(32)), "usage 4"),
        (TlsaRecord(255, 0, 1, bytes(32)), "usage 255"),
        (TlsaRecord(3, 2, 1, bytes(32)), "selector 2"),
        (TlsaRecord(3, 1, 3, bytes(32)), "matching type 3"),
        (TlsaRecord(3, 1, 1, bytes(31)), "wants 32"),
        (TlsaRecord(3, 1, 1, bytes(33)), "wants 32"),
        (TlsaRecord(3, 1, 2, bytes(32)), "wants 64"),
        (TlsaRecord(3, 1, 0, b""), "no data"),
    ],
)
def test_an_association_with_a_code_point_it_does_not_know_or_malformed_data_is_unusable(
    bad: TlsaRecord, why: str
) -> None:
    """RFC 6698 section 4.1 paragraph 7, and RFC 7671 section 9 paragraph 4 for the digest length."""
    reason = dane.unusable_reason(bad)
    assert reason is not None
    assert why in reason
    result = dane.match_chain([bad], [b"not even a certificate"])
    assert result.outcome is Outcome.NO_USABLE_RECORDS
    assert result.unusable == ((bad, reason),)


def test_no_usable_records_is_not_the_same_answer_as_records_that_did_not_match(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    """RFC 6698 section 4.1 paragraph 9: zero usable means normal TLS; usable but unmatched means abort."""
    leaf, mid, _ = chain
    unusable = TlsaRecord(9, 9, 9, b"x")
    wrong = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA256, mid.spki)
    assert dane.match_chain([unusable], [leaf.der]).outcome is Outcome.NO_USABLE_RECORDS
    assert dane.match_chain([], [leaf.der]).outcome is Outcome.NO_USABLE_RECORDS
    assert dane.match_chain([unusable, wrong], [leaf.der]).outcome is Outcome.NO_MATCH


def test_an_unusable_record_beside_a_matching_one_does_not_hide_the_match(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    leaf, _, _ = chain
    good = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA256, leaf.spki)
    junk = TlsaRecord(3, 1, 1, b"short")
    result = dane.match_chain([junk, good], [leaf.der])
    assert result.outcome is Outcome.MATCH
    assert result.unusable[0][0] == junk


def test_digest_agility_ignores_a_weaker_digest_when_a_stronger_one_is_published(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    """RFC 7671 section 9 paragraph 7: a key matching only the weaker "3 1 1" record is not accepted.

    The published pair is "3 1 1" for the attacker's key and "3 1 2" for the real one. The attacker's key
    matches the SHA-256 record, but agility discards that record because a SHA-512 record exists for the same
    usage and selector, so the attacker's key is refused and the real key accepted.
    """
    leaf, mid, _ = chain
    weak = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA256, mid.spki)
    strong = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA512, leaf.spki)
    assert dane.match_chain([weak, strong], [mid.der]).outcome is Outcome.NO_MATCH
    assert dane.match_chain([weak, strong], [leaf.der]).outcome is Outcome.MATCH
    # Without the stronger record the weaker one is all there is, so it is used.
    assert dane.match_chain([weak], [mid.der]).outcome is Outcome.MATCH


def test_agility_is_per_usage_and_selector_and_keeps_full_records(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    leaf, mid, _ = chain
    cert_sha256 = record(USAGE_DANE_EE, SELECTOR_CERT, MATCH_SHA256, leaf.der)
    spki_sha512 = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA512, mid.spki)
    full = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_FULL, leaf.spki)
    kept = dane.agile_subset([cert_sha256, spki_sha512, full])
    assert kept == (cert_sha256, spki_sha512, full)
    spki_sha256 = record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA256, leaf.spki)
    assert dane.agile_subset([spki_sha256, spki_sha512, full]) == (spki_sha512, full)
    # A client may order strength differently: here SHA-256 is preferred.
    assert dane.agile_subset([spki_sha256, spki_sha512], strength=(MATCH_SHA256, MATCH_SHA512)) == (
        spki_sha256,
    )


def test_a_certificate_that_cannot_be_read_for_the_spki_is_reported_not_counted_as_a_plain_miss(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    leaf, _, _ = chain
    garbage = b"\x30\x03\x01\x01\x01"
    wanted = record(USAGE_PKIX_TA, SELECTOR_SPKI, MATCH_SHA256, leaf.spki)
    result = dane.match_chain([wanted], [garbage, leaf.der])
    assert result.outcome is Outcome.MATCH
    assert result.unselectable == ((wanted, 0),)
    assert [position for _, position in result.matched] == [1]
    # The whole-certificate selector needs no parse, so a garbage presentation is still compared octet for octet.
    cert = record(USAGE_DANE_EE, SELECTOR_CERT, MATCH_FULL, garbage)
    assert dane.match_chain([cert], [garbage]).outcome is Outcome.MATCH


def test_the_stored_spki_slice_not_a_re_encoding_is_what_is_hashed(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    leaf, _, _ = chain
    assert dane.select(leaf.der, SELECTOR_SPKI) == leaf.spki
    assert dane.select(leaf.der, SELECTOR_SPKI) in leaf.der
    with pytest.raises(ValueError, match="selector 7"):
        dane.select(leaf.der, 7)


def test_rdata_is_three_octets_then_the_association_data() -> None:
    parsed = dane.parse_rdata(bytes([3, 1, 1]) + bytes(range(32)))
    assert parsed == TlsaRecord(3, 1, 1, bytes(range(32)))
    assert dane.unusable_reason(parsed) is None
    assert dane.parse_rdata(bytes([3, 1, 0])).data == b""
    with pytest.raises(TlsaFormatError, match="three header octets"):
        dane.parse_rdata(b"\x03\x01")


# -- cl.dane-position-zero: which matches may act as a trust anchor ---------------------------------


def _ca_certificate(*, ca: bool | None) -> Presented:
    """A self-signed certificate with basicConstraints cA=`ca`, or with no basicConstraints at all for None."""
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "pos0.test")])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
    )
    if ca is not None:
        builder = builder.add_extension(
            x509.BasicConstraints(ca=ca, path_length=None), critical=True
        )
    cert = builder.sign(key, hashes.SHA256())
    return Presented(
        cert.public_bytes(serialization.Encoding.DER),
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    )


def test_usage_2_may_anchor_at_position_zero_because_rfc_7671_lets_a_record_publish_the_server_certificate() -> (
    None
):
    """RFC 7671 section 5.2 paragraph 1: "2 0 0" records that publish the server certificate in full."""
    leaf = _ca_certificate(ca=None)  # a plain self-signed server certificate, no CA assertion
    presented = [leaf.der]
    found = dane.match_chain(
        [record(USAGE_DANE_TA, SELECTOR_CERT, MATCH_FULL, leaf.der)], presented
    )
    result = dane.trust_anchor_matches(found, presented)
    assert [position for _, position in result.anchors] == [0]
    assert result.excluded == ()


@pytest.mark.parametrize("ca", [None, False])
def test_usage_0_may_not_anchor_at_a_position_zero_that_is_not_a_ca(ca: bool | None) -> None:
    """RFC 6698 section 2.1.1: usage 0 is "a CA certificate"; no basicConstraints and cA=FALSE both fail."""
    leaf = _ca_certificate(ca=ca)
    presented = [leaf.der]
    found = dane.match_chain(
        [record(USAGE_PKIX_TA, SELECTOR_SPKI, MATCH_SHA256, leaf.spki)], presented
    )
    assert found.outcome is Outcome.MATCH, (
        "the record does select the certificate; only its role is refused"
    )
    result = dane.trust_anchor_matches(found, presented)
    assert result.anchors == ()
    assert [(position, "CA certificate" in why) for _, position, why in result.excluded] == [
        (0, True)
    ]


def test_usage_0_may_anchor_at_position_zero_when_that_certificate_asserts_ca() -> None:
    leaf = _ca_certificate(ca=True)
    presented = [leaf.der]
    found = dane.match_chain(
        [record(USAGE_PKIX_TA, SELECTOR_CERT, MATCH_SHA256, leaf.der)], presented
    )
    assert [p for _, p in dane.trust_anchor_matches(found, presented).anchors] == [0]


def test_matches_deeper_in_the_chain_anchor_and_end_entity_usages_anchor_nothing(
    chain: tuple[Presented, Presented, Presented],
) -> None:
    leaf, mid, root = chain
    presented = ders((leaf, mid, root))
    records = [
        record(USAGE_PKIX_TA, SELECTOR_SPKI, MATCH_SHA256, mid.spki),
        record(USAGE_DANE_TA, SELECTOR_SPKI, MATCH_SHA256, root.spki),
        record(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA256, leaf.spki),
        record(USAGE_PKIX_EE, SELECTOR_SPKI, MATCH_SHA256, leaf.spki),
    ]
    found = dane.match_chain(records, presented)
    assert len(found.matched) == 4
    result = dane.trust_anchor_matches(found, presented)
    assert sorted((r.usage, p) for r, p in result.anchors) == [
        (USAGE_PKIX_TA, 1),
        (USAGE_DANE_TA, 2),
    ]
    assert result.excluded == ()
