"""`cl.profile-findings`: RFC 5280 profile departures recorded as findings with paragraph refs, never raised.

Certificates are built with `cryptography`'s builders and throwaway keys. Each test names the paragraph it
exercises; the paragraphs were read through primarysource on 2026-11-14.
"""

from __future__ import annotations

import dataclasses
import datetime

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtensionOID, NameOID

from certledger.profile import dns_name_conforms, entry_profile_findings, profile_findings

NOW = datetime.datetime(2026, 11, 14, tzinfo=datetime.UTC)
CA_KEY = ec.generate_private_key(ec.SECP256R1())
CA_NAME = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "profile test CA")])


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _aki() -> x509.AuthorityKeyIdentifier:
    return x509.AuthorityKeyIdentifier.from_issuer_public_key(CA_KEY.public_key())


def build(
    *extensions: tuple[x509.ExtensionType, bool],
    subject: x509.Name | None = None,
    aki: bool = True,
) -> bytes:
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(
            x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "leaf")])
            if subject is None
            else subject
        )
        .issuer_name(CA_NAME)
        .public_key(key.public_key())
        .serial_number(7)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
    )
    if aki:
        builder = builder.add_extension(_aki(), critical=False)
    for extension, critical in extensions:
        builder = builder.add_extension(extension, critical=critical)
    return _der(builder.sign(CA_KEY, hashes.SHA256()))


def san(*names: str, critical: bool = False) -> tuple[x509.ExtensionType, bool]:
    return x509.SubjectAlternativeName([x509.DNSName(n) for n in names]), critical


def ku(**bits: bool) -> tuple[x509.ExtensionType, bool]:
    fields = dict.fromkeys(
        (
            "digital_signature",
            "content_commitment",
            "key_encipherment",
            "data_encipherment",
            "key_agreement",
            "key_cert_sign",
            "crl_sign",
            "encipher_only",
            "decipher_only",
        ),
        False,
    )
    fields.update(bits)
    return x509.KeyUsage(**fields), True


def test_an_underscore_dnsname_is_a_finding_not_an_indexed_name() -> None:
    """RFC5280§4.2.1.6¶6: a dNSName MUST be in the preferred name syntax (RFC1034§3.5, RFC1123§2.1)."""
    report = profile_findings(build(san("good.example", "bad_name.example")))
    assert report.rules == ("dnsname-preferred-syntax",)
    finding = report.findings[0]
    assert (finding.ref, finding.level, finding.value) == (
        "RFC5280§4.2.1.6¶6",
        "MUST",
        "bad_name.example",
    )
    assert report.conforming_dns_names == ("good.example",)
    assert report.nonconforming_dns_names == (b"bad_name.example",)


@pytest.mark.parametrize(
    ("name", "conforms"),
    [
        ("example.com", True),
        ("1password.example", True),  # RFC1123§2.1¶1: a label may start with a digit
        ("xn--bcher-kva.example", True),  # an A-label is LDH (RFC9549§2.3)
        ("*.example.com", True),  # RFC5280§4.2.1.6¶13 leaves wildcards to the application
        ("-edge.example", False),
        ("edge-.example", False),
        ("a_b.example", False),
        ("f*.example", False),
        ("www.*.example", False),
        ("a..example", False),
        ("trailing.example.", False),
        ("x" * 64 + ".example", False),  # RFC1034§3.5¶14: labels are 63 characters or less
        (" ", False),
        ("", False),
    ],
)
def test_preferred_name_syntax(name: str, conforms: bool) -> None:
    assert dns_name_conforms(name) is conforms


def test_a_space_dnsname_is_its_own_finding() -> None:
    """RFC5280§4.2.1.6¶6: a dNSName of " " MUST NOT be used."""
    report = profile_findings(build(san(" ")))
    assert report.rules == ("dnsname-space",)
    assert report.findings[0].level == "MUST NOT"


def test_an_empty_subject_needs_a_critical_san() -> None:
    """RFC5280§4.2.1.6¶3: empty subject means a subjectAltName marked critical."""
    empty = x509.Name([])
    assert profile_findings(build(san("a.example", critical=True), subject=empty)).findings == ()
    report = profile_findings(build(san("a.example"), subject=empty))
    assert report.rules == ("san-critical-for-empty-subject",)
    assert report.findings[0].ref == "RFC5280§4.2.1.6¶3"
    with_subject = profile_findings(build(san("a.example", critical=True)))
    assert with_subject.rules == ("san-noncritical-with-subject",)
    assert with_subject.findings[0].level == "SHOULD"


def test_keycertsign_without_ca() -> None:
    """RFC5280§4.2.1.9¶2: without cA, keyCertSign MUST NOT be asserted."""
    report = profile_findings(
        build(ku(digital_signature=True, key_cert_sign=True), san("a.example"))
    )
    assert "keycertsign-without-ca" in report.rules
    found = next(f for f in report.findings if f.rule == "keycertsign-without-ca")
    assert (found.ref, found.level) == ("RFC5280§4.2.1.9¶2", "MUST NOT")


def test_basic_constraints_in_a_signing_ca_must_be_critical() -> None:
    """RFC5280§4.2.1.9¶4: MUST mark the extension critical in CA certificates that sign certificates."""
    noncritical = profile_findings(
        build((x509.BasicConstraints(ca=True, path_length=0), False), ku(key_cert_sign=True))
    )
    assert noncritical.rules == ("basic-constraints-critical",)
    critical = profile_findings(
        build((x509.BasicConstraints(ca=True, path_length=0), True), ku(key_cert_sign=True))
    )
    assert critical.findings == ()


def test_pathlen_without_ca_or_without_keycertsign() -> None:
    """RFC5280§4.2.1.9¶5: no pathLenConstraint unless cA and keyUsage asserts keyCertSign."""
    no_keycertsign = profile_findings(
        build((x509.BasicConstraints(ca=True, path_length=1), True), ku(crl_sign=True))
    )
    assert no_keycertsign.rules == ("pathlen-without-ca-keycertsign",)
    assert no_keycertsign.findings[0].ref == "RFC5280§4.2.1.9¶5"
    no_key_usage = profile_findings(build((x509.BasicConstraints(ca=True, path_length=1), True)))
    assert no_key_usage.rules == ("pathlen-without-ca-keycertsign",)


def test_name_constraints_must_be_critical_non_empty_and_in_a_ca() -> None:
    """RFC5280§4.2.1.10¶1 and ¶3."""
    constraints = x509.NameConstraints([x509.DNSName("example.com")], None)
    ca = (x509.BasicConstraints(ca=True, path_length=None), True)
    assert profile_findings(build(ca, ku(key_cert_sign=True), (constraints, True))).findings == ()
    noncritical = profile_findings(build(ca, ku(key_cert_sign=True), (constraints, False)))
    assert noncritical.rules == ("name-constraints-critical",)
    in_leaf = profile_findings(build((constraints, True)))
    assert in_leaf.rules == ("name-constraints-in-non-ca",)
    empty = x509.UnrecognizedExtension(ExtensionOID.NAME_CONSTRAINTS, b"\x30\x00")
    empty_report = profile_findings(build(ca, ku(key_cert_sign=True), (empty, True)))
    assert empty_report.rules == ("name-constraints-empty",)
    assert empty_report.findings[0].ref == "RFC5280§4.2.1.10¶3"


def test_aki_key_identifier_rules() -> None:
    """RFC5280§4.2.1.1¶2 (keyIdentifier MUST be present unless self-signed) and ¶5 (non-critical)."""
    missing = profile_findings(build(aki=False))
    assert missing.rules == ("aki-keyid-missing",)
    assert missing.findings[0].ref == "RFC5280§4.2.1.1¶2"
    critical = profile_findings(build((_aki(), True), aki=False))
    assert critical.rules == ("aki-critical",)
    # A self-signed certificate may omit it.
    key = ec.generate_private_key(ec.SECP256R1())
    root = (
        x509.CertificateBuilder()
        .subject_name(CA_NAME)
        .issuer_name(CA_NAME)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    assert profile_findings(_der(root)).findings == ()


def test_aki_should_match_the_issuer_established_identifier() -> None:
    """RFC5280§4.2.1.1¶3: SHOULD use the previously established identifier, checked when the issuer is given."""
    issuer = (
        x509.CertificateBuilder()
        .subject_name(CA_NAME)
        .issuer_name(CA_NAME)
        .public_key(CA_KEY.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier(b"\x01" * 20), critical=False)
        .sign(CA_KEY, hashes.SHA256())
    )
    report = profile_findings(build(), issuer=_der(issuer))
    assert report.rules == ("aki-keyid-established",)
    assert report.findings[0].level == "SHOULD"


def test_unreadable_certificates_and_entries_are_unknown_not_clean() -> None:
    report = profile_findings(b"not a certificate")
    assert report.findings == ()
    assert [u.level for u in report.unknown] == ["UNKNOWN"]
    from test_ca_graph import PRIMARY, record_for

    stored = record_for(PRIMARY["entries"][0])
    opaque = dataclasses.replace(stored, certificate=None, parse_issue="unframeable")
    assert entry_profile_findings(opaque).unknown[0].rule == "certificate"
    underscore = dataclasses.replace(stored, certificate=build(san("a_b.example")))
    assert entry_profile_findings(underscore).rules == ("dnsname-preferred-syntax",)
