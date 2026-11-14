"""`cl.dane-topmost-signed-by`: RFC 7671 section 5.2.3 paragraph 10, through `pkix`'s signature and validity checks.

The paragraph (read through the rfclib mirror on 2026-11-13; RFC 7671 has no erratum, RFC 6698's one, 3594, is
rejected and is not on this rule): when no chain element matches a public key a TLSA record specifies and at
least one "2 1 0" record is available, a client RECOMMENDED to check that the chain's topmost certificate is
signed by that key and has not expired. The oracle for the certificates is `cryptography`; the signatures are
checked by `pkix`, which has its own differential tests against `cryptography`.
"""

from __future__ import annotations

import datetime
import hashlib

import pytest
import sigwire.verify
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

from certledger import dane
from certledger.dane import (
    MATCH_FULL,
    MATCH_SHA256,
    SELECTOR_SPKI,
    USAGE_DANE_TA,
    TlsaRecord,
    TopmostStatus,
    topmost_signed_by,
)

NOT_BEFORE = datetime.datetime(2026, 11, 1, tzinfo=datetime.UTC)
NOW = datetime.datetime(2026, 11, 13, tzinfo=datetime.UTC)


def spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def cert(
    subject: str,
    key: ec.EllipticCurvePrivateKey,
    issuer: str,
    signer: ec.EllipticCurvePrivateKey,
    *,
    days: int = 30,
) -> bytes:
    built = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, subject)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=days))
        .sign(signer, hashes.SHA256())
    )
    return built.public_bytes(serialization.Encoding.DER)


@pytest.fixture(scope="module")
def keys() -> dict[str, ec.EllipticCurvePrivateKey]:
    names = ("ta", "mid", "leaf", "other")
    return {name: ec.generate_private_key(ec.SECP256R1()) for name in names}


@pytest.fixture(scope="module")
def served(keys: dict[str, ec.EllipticCurvePrivateKey]) -> list[bytes]:
    """Leaf and intermediate as a server sends them with the TA's certificate left out."""
    mid = cert("mid.test", keys["mid"], "ta.test", keys["ta"])
    leaf = cert("host.test", keys["leaf"], "mid.test", keys["mid"])
    return [leaf, mid]


def two_one_zero(key: ec.EllipticCurvePrivateKey) -> TlsaRecord:
    return TlsaRecord(USAGE_DANE_TA, SELECTOR_SPKI, MATCH_FULL, spki(key))


def test_a_chain_topped_by_a_certificate_the_record_key_signed_is_eligible(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    """The paragraph's own case: the TA certificate is not in the chain and the key in "2 1 0" signed the top."""
    record = two_one_zero(keys["ta"])
    result = topmost_signed_by([record], served, NOW)
    assert result.status is TopmostStatus.SIGNED
    assert result.eligible
    assert result.record == record


def test_a_chain_topped_by_a_certificate_another_key_signed_is_not_eligible(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    result = topmost_signed_by([two_one_zero(keys["other"])], served, NOW)
    assert result.status is TopmostStatus.NOT_SIGNED
    assert not result.eligible
    assert result.record is None


def test_any_of_several_two_one_zero_records_may_be_the_signing_key(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    records = [two_one_zero(keys["other"]), two_one_zero(keys["ta"])]
    result = topmost_signed_by(records, served, NOW)
    assert result.status is TopmostStatus.SIGNED
    assert result.record == records[1]


def test_a_leaf_only_chain_signed_by_the_record_key_is_eligible(
    keys: dict[str, ec.EllipticCurvePrivateKey],
) -> None:
    """When only the end-entity certificate was sent it is the topmost one."""
    leaf = cert("host.test", keys["leaf"], "ta.test", keys["ta"])
    assert topmost_signed_by([two_one_zero(keys["ta"])], [leaf], NOW).eligible


def test_an_expired_or_not_yet_valid_topmost_certificate_is_not_eligible(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    """ "... signed by the provided public key and has not expired": the signature alone is not enough."""
    record = two_one_zero(keys["ta"])
    late = topmost_signed_by([record], served, NOW + datetime.timedelta(days=60))
    assert late.status is TopmostStatus.NOT_CURRENT
    assert "expired" in late.detail
    early = topmost_signed_by([record], served, NOT_BEFORE - datetime.timedelta(days=1))
    assert early.status is TopmostStatus.NOT_CURRENT
    assert "not yet valid" in early.detail
    # the last instant of the period is inside it (RFC 5280 section 4.1.2.5, inclusive)
    edge = NOT_BEFORE + datetime.timedelta(days=30)
    assert topmost_signed_by([record], served, edge).eligible


def test_it_does_not_apply_when_a_chain_element_already_matches_a_dane_ta_record(
    keys: dict[str, ec.EllipticCurvePrivateKey],
) -> None:
    """ "If none of the server's certificate chain elements match a public key specified in a TLSA record": the
    ordinary rule decides when one does, and the fallback must not be a second, weaker way in."""
    mid = cert("mid.test", keys["mid"], "ta.test", keys["ta"])
    leaf = cert("host.test", keys["leaf"], "mid.test", keys["mid"])
    ta = cert("ta.test", keys["ta"], "ta.test", keys["ta"])
    result = topmost_signed_by([two_one_zero(keys["ta"])], [leaf, mid, ta], NOW)
    assert result.status is TopmostStatus.NOT_APPLICABLE
    assert not result.eligible
    # the intermediate's own key in a "2 1 0" record is a chain element match as well
    result = topmost_signed_by([two_one_zero(keys["mid"])], [leaf, mid], NOW)
    assert result.status is TopmostStatus.NOT_APPLICABLE


def test_only_a_usable_two_one_zero_record_makes_it_apply(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    """The record must be DANE-TA(2) SPKI(1) Full(0): a digest of the same key is a different record."""
    digest = TlsaRecord(
        USAGE_DANE_TA, SELECTOR_SPKI, MATCH_SHA256, hashlib.sha256(spki(keys["ta"])).digest()
    )
    assert topmost_signed_by([digest], served, NOW).status is TopmostStatus.NOT_APPLICABLE
    empty = TlsaRecord(USAGE_DANE_TA, SELECTOR_SPKI, MATCH_FULL, b"")
    assert topmost_signed_by([empty], served, NOW).status is TopmostStatus.NOT_APPLICABLE
    assert topmost_signed_by([], served, NOW).status is TopmostStatus.NOT_APPLICABLE
    assert (
        topmost_signed_by([two_one_zero(keys["ta"])], [], NOW).status
        is TopmostStatus.NOT_APPLICABLE
    )


def test_a_signature_over_altered_stored_bytes_is_not_eligible(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    """Trust model I3: the signature covers the stored tbsCertificate, so one changed octet breaks it."""
    leaf, mid = served
    assert mid.count(b"mid.test") == 1  # the subject name; the issuer is "ta.test"
    forged = mid.replace(b"mid.test", b"mid.tesu", 1)
    result = topmost_signed_by([two_one_zero(keys["ta"])], [leaf, forged], NOW)
    assert result.status is TopmostStatus.NOT_SIGNED


def test_a_signature_the_policy_refuses_to_verify_is_unsupported_not_forged(
    keys: dict[str, ec.EllipticCurvePrivateKey],
) -> None:
    """Trust model I7: a policy that lists no algorithm refuses every signature ("An algorithm with no row is
    refused"), which is a statement about the policy and not about the server, so it must not read as
    "not signed"."""
    top = cert("mid.test", keys["mid"], "ta.test", keys["ta"])
    refuse_all = sigwire.verify.Policy("refuse-all")
    result = topmost_signed_by([two_one_zero(keys["ta"])], [top], NOW, policy=refuse_all)
    assert result.status is TopmostStatus.UNSUPPORTED
    assert not result.eligible
    assert "SignaturePolicyRefused" in result.detail


def test_a_record_whose_key_cannot_be_read_is_unsupported(
    served: list[bytes],
) -> None:
    junk = TlsaRecord(USAGE_DANE_TA, SELECTOR_SPKI, MATCH_FULL, b"\x01\x02\x03")
    result = topmost_signed_by([junk], served, NOW)
    assert result.status is TopmostStatus.UNSUPPORTED
    assert not result.eligible


def test_a_naive_time_is_refused_because_this_module_reads_no_clock(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    with pytest.raises(ValueError, match="timezone-aware"):
        topmost_signed_by([two_one_zero(keys["ta"])], served, datetime.datetime(2026, 11, 13))


def test_the_fallback_is_not_a_position_match_chain_reports(
    keys: dict[str, ec.EllipticCurvePrivateKey], served: list[bytes]
) -> None:
    """`match_chain` still answers NO_MATCH for this chain: the paragraph is a separate, opt-in check."""
    result = dane.match_chain([two_one_zero(keys["ta"])], served)
    assert result.outcome is dane.Outcome.NO_MATCH
    assert topmost_signed_by([two_one_zero(keys["ta"])], served, NOW).eligible
