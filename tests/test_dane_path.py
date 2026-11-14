"""`cl.dane-ta-path` and `cl.dane-ta-full-absent`: DANE-TA(2) resolved by path validation and a name check.

The certificates are built with `cryptography`, so the chain under test is not produced by the code that checks it.
Each rule is cited by paragraph and was read through the primarysource `rfc_*` tools on 2026-11-14:
RFC7671§5.2.2¶5 (a "2 0 0" TA certificate may be absent from the handshake, and the client MUST still verify),
RFC7671§5.2¶5 and §10.2¶3 (the leaf name check), RFC7671§5.2.1¶2 (TA constraints), RFC7671§5.2.3¶10 (the
topmost-signed-by fallback), RFC7671§4¶1 (PKIX usages need a trust store) and RFC7673§4.2¶2 (DANE-EE skips names).
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass

import pytest
from _support import a_receipt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from pkix.identity import reference_identifier

from certledger import PathOutcome, State, TrustClass, assess
from certledger.dane import (
    MATCH_FULL,
    MATCH_SHA256,
    SELECTOR_CERT,
    SELECTOR_SPKI,
    USAGE_DANE_EE,
    USAGE_DANE_TA,
    USAGE_PKIX_EE,
    USAGE_PKIX_TA,
    TlsaRecord,
)
from certledger.danegate import DaneVerdict, DnssecStatus, GateStatus, dane_gate
from certledger.danenames import host_reference_ids
from certledger.danepath import TaSource, TaStatus, dane_ta_candidates, validate_dane_ta
from certledger.heads import HeadRecord

NOW = datetime.datetime(2026, 11, 14, 12, 0, tzinfo=datetime.UTC)
OWNER = "_443._tcp.host.test."
REFS = host_reference_ids(OWNER, "host.test")


@dataclass(frozen=True)
class Issued:
    der: bytes
    spki: bytes
    key: ec.EllipticCurvePrivateKey
    name: str


def issue(
    name: str,
    issuer: Issued | None,
    *,
    ca: bool,
    path_length: int | None = None,
    san: str | None = None,
    not_after: datetime.datetime | None = None,
) -> Issued:
    key = ec.generate_private_key(ec.SECP256R1())
    signer_key = key if issuer is None else issuer.key
    issuer_name = name if issuer is None else issuer.name
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, issuer_name)]))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW - datetime.timedelta(days=1))
        .not_valid_after(not_after or NOW + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=path_length), critical=True)
    )
    if ca:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if san is not None:
        builder = builder.add_extension(
            x509.SubjectAlternativeName([x509.DNSName(san)]), critical=False
        )
    cert = builder.sign(signer_key, hashes.SHA256())
    return Issued(
        cert.public_bytes(serialization.Encoding.DER),
        key.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
        key,
        name,
    )


@dataclass(frozen=True)
class Pki:
    root: Issued
    mid: Issued
    leaf: Issued


def pki(*, root_path_length: int | None = None, san: str = "host.test") -> Pki:
    root = issue("Root TA", None, ca=True, path_length=root_path_length)
    mid = issue("Issuing CA", root, ca=True)
    leaf = issue("host", mid, ca=False, san=san)
    return Pki(root, mid, leaf)


@pytest.fixture(scope="module")
def p() -> Pki:
    return pki()


def full_cert(cert: Issued, usage: int = USAGE_DANE_TA) -> TlsaRecord:
    return TlsaRecord(usage, SELECTOR_CERT, MATCH_FULL, cert.der)


def sha256(cert: Issued, usage: int, selector: int = SELECTOR_CERT) -> TlsaRecord:
    selected = cert.der if selector == SELECTOR_CERT else cert.spki
    return TlsaRecord(usage, selector, MATCH_SHA256, hashlib.sha256(selected).digest())


def gate(records: list[TlsaRecord], chain: list[bytes], **kw: object) -> DaneVerdict:
    return dane_gate(DnssecStatus.SECURE, records, chain, at=NOW, references=REFS, **kw)  # type: ignore[arg-type]


def test_a_dane_ta_full_certificate_absent_from_the_handshake_still_authenticates(p: Pki) -> None:
    """RFC7671§5.2.2¶5: with a "2 0 0" record the TA certificate is optional in the handshake, and the client
    MUST be able to verify the chain from DNS alone. Before the fix this was NO_MATCH, the impostor's answer."""
    records = [full_cert(p.root)]
    chain = [p.leaf.der, p.mid.der]  # the root is only in DNS
    verdict = gate(records, chain)
    assert verdict.status is GateStatus.AUTHENTICATED, verdict.detail
    assert verdict.authenticated
    assert verdict.path is not None
    assert verdict.path.attempts[-1].source is TaSource.DNS_FULL_CERTIFICATE
    # Without a time and identifiers the route still exists: it is pending, never the impostor's NO_MATCH.
    pending = dane_gate(DnssecStatus.SECURE, records, chain)
    assert pending.status is GateStatus.PATH_VALIDATION_PENDING
    assert not pending.authenticated


def test_an_absent_full_certificate_does_not_authenticate_a_chain_another_root_issued(
    p: Pki,
) -> None:
    """The DNS-only anchor is still an anchor: a chain it did not issue does not validate under it."""
    other = pki()
    verdict = gate([full_cert(p.root)], [other.leaf.der, other.mid.der])
    assert verdict.status is GateStatus.DANE_TA_REJECTED
    assert not verdict.authenticated


def test_a_presented_anchor_matched_by_digest_authenticates_after_the_walk_and_the_name_check(
    p: Pki,
) -> None:
    """RFC7671§5.2¶5 and §10.2¶3: path validation to the matched certificate, then the leaf names."""
    verdict = gate([sha256(p.mid, USAGE_DANE_TA)], [p.leaf.der, p.mid.der, p.root.der])
    assert verdict.status is GateStatus.AUTHENTICATED, verdict.detail
    assert verdict.path is not None
    attempt = verdict.path.attempts[-1]
    assert (attempt.source, attempt.position) == (TaSource.PRESENTED, 1)
    assert attempt.identity is not None
    assert str(attempt.identity.reference) == "host.test"
    assert attempt.revocation_checked is False, "the waiver is recorded, not hidden"


def test_a_leaf_without_the_tlsa_base_domain_is_rejected_whatever_the_path(p: Pki) -> None:
    """RFC7671§10.2¶3: the primary name MUST be the TLSA base domain; a valid path alone is not enough."""
    wrong = pki(san="elsewhere.test")
    verdict = gate([sha256(wrong.mid, USAGE_DANE_TA)], [wrong.leaf.der, wrong.mid.der])
    assert verdict.status is GateStatus.DANE_TA_REJECTED
    assert "name check" in verdict.detail


def test_an_expired_leaf_under_a_matched_anchor_is_rejected(p: Pki) -> None:
    leaf = issue(
        "host", p.mid, ca=False, san="host.test", not_after=NOW - datetime.timedelta(hours=1)
    )
    verdict = gate([sha256(p.mid, USAGE_DANE_TA)], [leaf.der, p.mid.der])
    assert verdict.status is GateStatus.DANE_TA_REJECTED


def test_the_ta_certificates_path_length_constraint_is_applied() -> None:
    """RFC7671§5.2.1¶2: the client SHOULD apply constraints from the TA certificate, such as path length."""
    tight = pki(root_path_length=0)
    verdict = gate([full_cert(tight.root)], [tight.leaf.der, tight.mid.der])
    assert verdict.status is GateStatus.DANE_TA_REJECTED
    assert "path length" in verdict.detail


def test_the_topmost_signed_by_fallback_authenticates_only_with_the_rest_of_the_chain(
    p: Pki,
) -> None:
    """RFC7671§5.2.3¶10: no chain element matches, a "2 1 0" key signed the topmost certificate, the rest of
    the chain validates and the leaf names match: authenticated."""
    record = TlsaRecord(USAGE_DANE_TA, SELECTOR_SPKI, MATCH_FULL, p.root.spki)
    verdict = gate([record], [p.leaf.der, p.mid.der])
    assert verdict.status is GateStatus.AUTHENTICATED, verdict.detail
    assert verdict.path is not None
    assert verdict.path.attempts[-1].source is TaSource.TOPMOST_SIGNED_BY
    wrong = pki(san="elsewhere.test")
    signed_wrong = TlsaRecord(USAGE_DANE_TA, SELECTOR_SPKI, MATCH_FULL, wrong.root.spki)
    rejected = gate([signed_wrong], [wrong.leaf.der, wrong.mid.der])
    assert rejected.status is GateStatus.DANE_TA_REJECTED


def test_the_topmost_fallback_is_rejected_when_another_key_signed_the_top(p: Pki) -> None:
    stranger = ec.generate_private_key(ec.SECP256R1()).public_key()
    record = TlsaRecord(
        USAGE_DANE_TA,
        SELECTOR_SPKI,
        MATCH_FULL,
        stranger.public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        ),
    )
    verdict = gate([record], [p.leaf.der, p.mid.der])
    assert verdict.status is GateStatus.DANE_TA_REJECTED
    assert "not-signed" in verdict.detail


def test_a_record_that_publishes_the_server_certificate_anchors_it_and_still_needs_the_name(
    p: Pki,
) -> None:
    """RFC7671§5.2¶1: "2 0 0" records "that publish the server certificate in full"; RFC7671§10.2¶3 still binds."""
    assert gate([full_cert(p.leaf)], [p.leaf.der]).status is GateStatus.AUTHENTICATED
    other = issue("host", p.mid, ca=False, san="elsewhere.test")
    assert gate([full_cert(other)], [other.der]).status is GateStatus.DANE_TA_REJECTED


@pytest.mark.parametrize("usage", [USAGE_PKIX_TA, USAGE_PKIX_EE])
def test_pkix_usages_need_a_trust_store_and_never_fall_back(p: Pki, usage: int) -> None:
    """RFC7671§4¶1: PKIX-TA(0) and PKIX-EE(1) need preconfigured CA trust anchors, which certledger does not
    keep. They are unauthenticated with that reason, even with a time and identifiers to walk with."""
    target = p.root if usage == USAGE_PKIX_TA else p.leaf
    verdict = gate([sha256(target, usage)], [p.leaf.der, p.mid.der, p.root.der])
    assert verdict.status is GateStatus.PKIX_TRUST_STORE_REQUIRED
    assert not verdict.authenticated
    assert verdict.path is None, "no DANE-TA walk stands in for a PKIX answer"


def test_a_pkix_match_beside_a_failing_dane_ta_route_does_not_authenticate(p: Pki) -> None:
    other = pki()
    records = [sha256(p.leaf, USAGE_PKIX_EE), full_cert(other.root)]
    verdict = gate(records, [p.leaf.der, p.mid.der])
    assert verdict.status is GateStatus.DANE_TA_REJECTED
    assert "PKIX trust store" in verdict.detail


def test_dane_ee_skips_name_checks(p: Pki) -> None:
    """RFC7673§4.2¶2 and RFC7671§10.2¶3: a DANE-EE(3) match ignores reference identifier checks."""
    wrong = pki(san="elsewhere.test")
    verdict = gate([sha256(wrong.leaf, USAGE_DANE_EE, SELECTOR_SPKI)], [wrong.leaf.der])
    assert verdict.status is GateStatus.AUTHENTICATED


def test_no_dane_ta_route_is_no_candidate_and_the_gate_still_says_no_match(p: Pki) -> None:
    other = pki()
    records = [sha256(other.mid, USAGE_DANE_TA)]
    assert not dane_ta_candidates(records, [p.leaf.der, p.mid.der])
    result = validate_dane_ta(records, [p.leaf.der, p.mid.der], NOW, REFS)
    assert result.status is TaStatus.NO_CANDIDATE
    assert gate(records, [p.leaf.der, p.mid.der]).status is GateStatus.NO_MATCH


def test_validate_dane_ta_refuses_a_naive_time_and_an_empty_identifier_list(p: Pki) -> None:
    with pytest.raises(ValueError, match="timezone"):
        validate_dane_ta([full_cert(p.root)], [p.leaf.der], datetime.datetime(2026, 11, 14), REFS)
    with pytest.raises(ValueError, match="reference identifier"):
        validate_dane_ta([full_cert(p.root)], [p.leaf.der], NOW, [])
    explicit = validate_dane_ta(
        [full_cert(p.root)], [p.leaf.der, p.mid.der], NOW, [reference_identifier("host.test")]
    )
    assert explicit.authenticated


def test_a_validated_dane_ta_path_feeds_assess_which_decides_the_state(p: Pki) -> None:
    """The gate never makes a state: `assess` reads the authenticated bit and decides (certledger/AGENTS.md)."""
    verdict = gate([full_cert(p.root)], [p.leaf.der, p.mid.der])
    head = HeadRecord(
        log_id=b"\x01" * 32,
        tree_size=10,
        root_hash=b"\x02" * 32,
        timestamp=int(NOW.timestamp() * 1000),
        accepted_utc=NOW.isoformat(),
        receipt=a_receipt(),
        bootstrap=False,
    )
    answered = PathOutcome(path_id="p", trust_class=TrustClass.LOCAL, head=head)
    observation = assess(b"\x01" * 32, "https://log.test", (verdict.apply(answered),), now=NOW)
    assert observation.state is State.SINGLE_PATH
