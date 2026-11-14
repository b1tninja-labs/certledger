"""`cl.name-constraints`: names an issuing CA certificate's constraints do not allow (RFC5280§4.2.1.10).

The certificates are built here with `cryptography`'s builders and throwaway keys; nothing is trusted. The
paragraphs exercised: ¶1 (all subject names MUST be located in the permitted space), ¶3 (an excluded name is
invalid whatever the permitted subtrees say), ¶4 (a constraint the application cannot process is not
satisfied - here, UNKNOWN), and ¶12 (the iPAddress constraint as address plus mask).
"""

from __future__ import annotations

import dataclasses
import datetime
import ipaddress

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ObjectIdentifier

from certledger.constraints import (
    ConstraintStatus,
    check_entry_constraints,
    check_name_constraints,
)

NOW = datetime.datetime(2026, 11, 14, tzinfo=datetime.UTC)


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def make_issuer(
    constraints: x509.NameConstraints | None, cn: str = "constrained CA"
) -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    builder = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(1)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
    )
    if constraints is not None:
        builder = builder.add_extension(constraints, critical=True)
    return key, builder.sign(key, hashes.SHA256())


def make_leaf(
    issuer_key: ec.EllipticCurvePrivateKey,
    issuer: x509.Certificate,
    names: list[x509.GeneralName],
    cn: str = "leaf",
) -> x509.Certificate:
    key = ec.generate_private_key(ec.SECP256R1())
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)]))
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(2)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
        .add_extension(x509.SubjectAlternativeName(names), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )


def test_a_leaf_outside_its_issuer_permitted_subtree_is_a_finding() -> None:
    """RFC5280§4.2.1.10¶1: every subject name MUST be located in the permitted space."""
    key, ca = make_issuer(x509.NameConstraints([x509.DNSName("example.com")], None))
    leaf = make_leaf(key, ca, [x509.DNSName("www.example.com"), x509.DNSName("evil.test")])
    report = check_name_constraints(_der(ca), _der(leaf))
    assert report.status is ConstraintStatus.VIOLATED
    assert [(f.kind, f.value, f.reason) for f in report.findings] == [
        ("dNSName", "evil.test", "not_permitted")
    ]
    assert report.findings[0].ref == "RFC5280§4.2.1.10¶1"
    assert report.names_checked == 3  # the subject DN and the two dNSNames


def test_a_leaf_inside_the_permitted_subtree_is_satisfied() -> None:
    key, ca = make_issuer(x509.NameConstraints([x509.DNSName("example.com")], None))
    leaf = make_leaf(key, ca, [x509.DNSName("example.com"), x509.DNSName("a.b.example.com")])
    report = check_name_constraints(_der(ca), _der(leaf))
    assert report.status is ConstraintStatus.SATISFIED
    assert report.findings == ()


def test_an_excluded_name_is_a_finding_whatever_permitted_says() -> None:
    """RFC5280§4.2.1.10¶3: a name in excludedSubtrees is invalid regardless of permittedSubtrees."""
    key, ca = make_issuer(
        x509.NameConstraints([x509.DNSName("example.com")], [x509.DNSName("secret.example.com")])
    )
    leaf = make_leaf(key, ca, [x509.DNSName("db.secret.example.com")])
    report = check_name_constraints(_der(ca), _der(leaf))
    assert report.status is ConstraintStatus.VIOLATED
    assert [(f.value, f.reason, f.ref) for f in report.findings] == [
        ("db.secret.example.com", "excluded", "RFC5280§4.2.1.10¶3")
    ]


def test_ip_address_constraints_compare_address_and_mask() -> None:
    """RFC5280§4.2.1.10¶12: an IPv4 constraint is eight octets, CIDR address then mask."""
    key, ca = make_issuer(
        x509.NameConstraints(
            [x509.IPAddress(ipaddress.ip_network("192.0.2.0/24"))],
            [x509.IPAddress(ipaddress.ip_network("192.0.2.128/25"))],
        )
    )
    leaf = make_leaf(
        key,
        ca,
        [
            x509.IPAddress(ipaddress.ip_address("192.0.2.10")),
            x509.IPAddress(ipaddress.ip_address("192.0.2.200")),
            x509.IPAddress(ipaddress.ip_address("198.51.100.1")),
        ],
    )
    report = check_name_constraints(_der(ca), _der(leaf))
    assert report.status is ConstraintStatus.VIOLATED
    assert sorted((f.value, f.reason) for f in report.findings) == [
        ("192.0.2.200", "excluded"),
        ("198.51.100.1", "not_permitted"),
    ]


def test_directory_name_constraint_applies_to_the_subject() -> None:
    """RFC5280§4.2.1.10¶10: directoryName restrictions apply to a non-empty subject field."""
    allowed = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Example")])
    key, ca = make_issuer(x509.NameConstraints([x509.DirectoryName(allowed)], None))
    leaf = make_leaf(key, ca, [x509.DNSName("example.com")], cn="outside")
    report = check_name_constraints(_der(ca), _der(leaf))
    assert report.status is ConstraintStatus.VIOLATED
    assert [(f.kind, f.reason) for f in report.findings] == [("directoryName", "not_permitted")]


def test_an_unprocessable_constraint_form_is_unknown_never_satisfied() -> None:
    """RFC5280§4.2.1.10¶4: process the constraint or reject; a monitor that cannot process says UNKNOWN."""
    rid = ObjectIdentifier("1.3.6.1.4.1.55555.1")
    key, ca = make_issuer(
        x509.NameConstraints([x509.RegisteredID(rid), x509.DNSName("example.com")], None)
    )
    leaf = make_leaf(key, ca, [x509.RegisteredID(rid), x509.DNSName("example.com")])
    report = check_name_constraints(_der(ca), _der(leaf))
    assert report.status is ConstraintStatus.UNKNOWN
    assert report.violations == ()
    assert [(f.kind, f.reason, f.ref) for f in report.unknown] == [
        ("registeredID", "unknown", "RFC5280§4.2.1.10¶4")
    ]
    # An unknown name does not hide a violation elsewhere in the same certificate.
    bad = make_leaf(key, ca, [x509.RegisteredID(rid), x509.DNSName("evil.test")])
    mixed = check_name_constraints(_der(ca), _der(bad))
    assert mixed.status is ConstraintStatus.VIOLATED
    assert {f.reason for f in mixed.findings} == {"unknown", "not_permitted"}


def test_an_unconstrained_issuer_and_an_unrelated_pair() -> None:
    key, ca = make_issuer(None)
    leaf = make_leaf(key, ca, [x509.DNSName("anything.test")])
    assert check_name_constraints(_der(ca), _der(leaf)).status is ConstraintStatus.UNCONSTRAINED
    _, other = make_issuer(x509.NameConstraints([x509.DNSName("x.test")], None), cn="other CA")
    unrelated = check_name_constraints(_der(other), _der(leaf))
    assert unrelated.status is ConstraintStatus.UNKNOWN
    assert "does not match" in unrelated.detail


def test_cross_signed_key_gets_one_answer_per_issuing_certificate() -> None:
    """Constraints belong to a CA certificate, not its SPKI: two certificates for one key, two verdicts."""
    key, constrained = make_issuer(x509.NameConstraints([x509.DNSName("example.com")], None))
    name = constrained.subject
    unconstrained = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "cross signer")]))
        .public_key(key.public_key())
        .serial_number(3)
        .not_valid_before(NOW)
        .not_valid_after(NOW + datetime.timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ec.generate_private_key(ec.SECP256R1()), hashes.SHA256())
    )
    leaf = make_leaf(key, constrained, [x509.DNSName("evil.test")])
    first = check_name_constraints(_der(constrained), _der(leaf))
    second = check_name_constraints(_der(unconstrained), _der(leaf))
    assert first.issuer_spki_sha256 == second.issuer_spki_sha256
    assert first.issuer_certificate_sha256 != second.issuer_certificate_sha256
    assert (first.status, second.status) == (
        ConstraintStatus.VIOLATED,
        ConstraintStatus.UNCONSTRAINED,
    )


def test_unreadable_input_is_unknown() -> None:
    _, ca = make_issuer(x509.NameConstraints([x509.DNSName("example.com")], None))
    assert check_name_constraints(b"\x30\x00", _der(ca)).status is ConstraintStatus.UNKNOWN
    assert check_name_constraints(_der(ca), b"junk").status is ConstraintStatus.UNKNOWN


def test_entry_records_are_accepted() -> None:
    from test_ca_graph import PRIMARY, record_for

    stored = record_for(PRIMARY["entries"][0])
    key, ca = make_issuer(x509.NameConstraints([x509.DNSName("example.com")], None))
    # The corpus entry was not issued by this CA, so the pair does not chain and the answer is unknown.
    assert check_entry_constraints(_der(ca), stored).status is ConstraintStatus.UNKNOWN
    leaf = make_leaf(key, ca, [x509.DNSName("evil.test")])
    issued = dataclasses.replace(stored, certificate=_der(leaf))
    assert check_entry_constraints(_der(ca), issued).status is ConstraintStatus.VIOLATED
    opaque = dataclasses.replace(stored, certificate=None, parse_issue="unframeable")
    assert check_entry_constraints(_der(ca), opaque).status is ConstraintStatus.UNKNOWN
