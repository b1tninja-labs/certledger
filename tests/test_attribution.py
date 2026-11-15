"""`cl.attribution`: an entry is attributed to an issuer only by a verified signature and a matching leaf.

The checks and their sources (read through primarysource): the chain head certifies the entry (RFC6962§3.1¶15,
RFC6962§3.1¶17, RFC9162§5.6¶6); a Precertificate Signing Certificate is CA:true, carries EKU
1.3.6.1.4.1.11129.2.4.4 and is directly certified by the final CA (RFC6962§3.1¶2); the leaf's `issuer_key_hash`
is the final CA's SPKI hash (RFC6962§3.2¶8, RFC9162§4.7¶4). A failed check is a logged-chain finding
(RFC9162§11.3¶1), returned as data. A check that cannot run is UNKNOWN.

Every certificate is built here with `cryptography`; the leaf and `extra_data` octets are framed by hand in the
RFC6962§3.1 and §3.4 layouts. The last test runs the module over the proved corpus fixture.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import pathlib

import sigwire.verify
from _support import a_receipt
from conftest import make_ca, make_leaf
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID, ObjectIdentifier

from certledger.attribution import (
    Finding,
    LinkStatus,
    Proof,
    Verdict,
    attribute,
    attribute_bytes,
)
from certledger.entries import EntryRecord

PSC_EKU = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.4")
POISON = ObjectIdentifier("1.3.6.1.4.1.11129.2.4.3")
type Key = ec.EllipticCurvePrivateKey


def _der(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.DER)


def _spki_sha256(cert: x509.Certificate) -> bytes:
    return hashlib.sha256(
        cert.public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
        )
    ).digest()


def _opaque24(data: bytes) -> bytes:
    return len(data).to_bytes(3, "big") + data


def _vector(chain: list[bytes]) -> bytes:
    return _opaque24(b"".join(_opaque24(cert) for cert in chain))


def x509_entry(certificate: bytes, chain: list[bytes]) -> tuple[bytes, bytes]:
    """(leaf_input, extra_data) for an x509_entry: MerkleTreeLeaf v1 timestamped_entry, then the chain vector."""
    leaf = b"\x00\x00" + (1700000000000).to_bytes(8, "big") + b"\x00\x00"
    leaf += _opaque24(certificate) + b"\x00\x00"
    return leaf, _vector(chain)


def precert_entry(
    precertificate: x509.Certificate, issuer_key_hash: bytes, chain: list[bytes]
) -> tuple[bytes, bytes]:
    """(leaf_input, extra_data) for a precert_entry: PreCert in the leaf, PrecertChainEntry in extra_data."""
    leaf = b"\x00\x00" + (1700000000000).to_bytes(8, "big") + b"\x00\x01"
    leaf += issuer_key_hash + _opaque24(precertificate.tbs_certificate_bytes) + b"\x00\x00"
    return leaf, _opaque24(_der(precertificate)) + _vector(chain)


def _window() -> tuple[datetime.datetime, datetime.datetime]:
    now = datetime.datetime.now(datetime.UTC)
    return now - datetime.timedelta(days=1), now + datetime.timedelta(days=90)


def make_intermediate(
    issuer_key: Key,
    issuer: x509.Certificate,
    name: str,
    *,
    ca: bool = True,
    psc_eku: bool = False,
) -> tuple[Key, x509.Certificate]:
    key = ec.generate_private_key(ec.SECP256R1())
    low, high = _window()
    builder = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]))
        .issuer_name(issuer.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(low)
        .not_valid_after(high)
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
    )
    if psc_eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage([PSC_EKU]), critical=False)
    return key, builder.sign(issuer_key, hashes.SHA256())


def make_precert(signer_key: Key, signer: x509.Certificate) -> x509.Certificate:
    """RFC6962§3.1¶2: an end-entity TBSCertificate plus the critical poison extension, signed by `signer`."""
    low, high = _window()
    return (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "precert.test")]))
        .issuer_name(signer.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(low)
        .not_valid_after(high)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(x509.UnrecognizedExtension(POISON, b"\x05\x00"), critical=True)
        .sign(signer_key, hashes.SHA256())
    )


def test_an_x509_entry_signed_by_its_chain_head_is_attributed_to_that_key() -> None:
    ca_key, ca = make_ca()
    _, leaf = make_leaf(ca_key, ca)
    leaf_input, extra = x509_entry(_der(leaf), [_der(ca)])
    record = EntryRecord.from_bytes(
        log_id=b"\x01" * 32, index=0, leaf_input=leaf_input, extra_data=extra, receipt=a_receipt()
    )

    result = attribute(record, extra)

    assert result.verdict is Verdict.ATTRIBUTED
    assert result.issuer_spki_sha256 == _spki_sha256(ca) == record.issuer
    assert result.proofs == {Proof.SIGNATURE}
    assert result.findings == ()


def test_an_x509_entry_whose_chain_head_did_not_sign_it_is_not_attributed() -> None:
    """RFC6962§3.1¶15 and RFC9162§5.6¶6: chain[0] MUST certify the entry. Here another CA's key signed it."""
    signer_key, signer = make_ca()
    _, impostor = make_ca()
    _, leaf = make_leaf(signer_key, signer)
    leaf_input, extra = x509_entry(_der(leaf), [_der(impostor)])

    result = attribute_bytes(leaf_input, extra)

    assert result.verdict is Verdict.REFUTED
    assert result.findings == (Finding.CHAIN_HEAD_DID_NOT_SIGN,)
    assert result.issuer_spki_sha256 is None
    # The claim the unsigned chain made is kept, so the finding names who was falsely credited.
    assert result.claimed_issuer == _spki_sha256(impostor)
    assert Proof.SIGNATURE not in result.proofs


def test_an_x509_entry_with_no_chain_that_does_not_certify_itself_is_a_missing_chain() -> None:
    ca_key, ca = make_ca()
    _, leaf = make_leaf(ca_key, ca)
    result = attribute_bytes(*x509_entry(_der(leaf), []))
    assert result.verdict is Verdict.REFUTED
    assert result.findings == (Finding.CHAIN_MISSING,)


def test_a_self_signed_root_with_no_chain_certifies_itself() -> None:
    _, root = make_ca()
    result = attribute_bytes(*x509_entry(_der(root), []))
    assert result.verdict is Verdict.ATTRIBUTED
    assert result.issuer_spki_sha256 == _spki_sha256(root)


def test_a_precert_signed_by_the_final_ca_is_attributed_by_signature_and_issuer_key_hash() -> None:
    ca_key, ca = make_ca()
    precert = make_precert(ca_key, ca)
    result = attribute_bytes(*precert_entry(precert, _spki_sha256(ca), [_der(ca)]))
    assert result.verdict is Verdict.ATTRIBUTED
    assert result.issuer_spki_sha256 == _spki_sha256(ca)
    assert result.proofs == {Proof.SIGNATURE, Proof.ISSUER_KEY_HASH}


def test_a_precert_signed_by_a_psc_is_attributed_to_the_ca_that_certified_the_psc() -> None:
    """RFC6962§3.1¶2 and §3.2¶8: the issuer is chain[1], never the Precertificate Signing Certificate."""
    ca_key, ca = make_ca()
    psc_key, psc = make_intermediate(ca_key, ca, "psc", psc_eku=True)
    precert = make_precert(psc_key, psc)

    result = attribute_bytes(*precert_entry(precert, _spki_sha256(ca), [_der(psc), _der(ca)]))

    assert result.verdict is Verdict.ATTRIBUTED
    assert result.issuer_spki_sha256 == _spki_sha256(ca) != _spki_sha256(psc)
    assert result.proofs == {Proof.SIGNATURE, Proof.PSC_CERTIFIED, Proof.ISSUER_KEY_HASH}


def test_a_signing_certificate_used_as_a_psc_without_the_eku_is_a_finding() -> None:
    ca_key, ca = make_ca()
    signer_key, signer = make_intermediate(ca_key, ca, "not-a-psc", psc_eku=False)
    precert = make_precert(signer_key, signer)

    result = attribute_bytes(*precert_entry(precert, _spki_sha256(ca), [_der(signer), _der(ca)]))

    assert result.verdict is Verdict.REFUTED
    assert result.findings == (Finding.PSC_WITHOUT_EKU,)


def test_a_psc_that_is_not_a_ca_is_a_finding() -> None:
    ca_key, ca = make_ca()
    psc_key, psc = make_intermediate(ca_key, ca, "psc", ca=False, psc_eku=True)
    precert = make_precert(psc_key, psc)

    result = attribute_bytes(*precert_entry(precert, _spki_sha256(ca), [_der(psc), _der(ca)]))

    assert result.verdict is Verdict.REFUTED
    assert result.findings == (Finding.PSC_NOT_CA,)


def test_a_psc_not_certified_by_the_final_ca_is_a_finding() -> None:
    """RFC6962§3.1¶2: the PSC "MUST be directly certified by" the CA that will sign the final certificate."""
    _, final = make_ca()
    other_key, other = make_ca()
    psc_key, psc = make_intermediate(other_key, other, "psc", psc_eku=True)
    precert = make_precert(psc_key, psc)

    result = attribute_bytes(*precert_entry(precert, _spki_sha256(final), [_der(psc), _der(final)]))

    assert result.verdict is Verdict.REFUTED
    assert result.findings == (Finding.PSC_NOT_CERTIFIED,)
    assert (
        Proof.SIGNATURE in result.proofs
    )  # the PSC did sign the precert; it is the PSC's own link that fails


def test_a_psc_with_no_final_ca_after_it_is_not_certified() -> None:
    ca_key, ca = make_ca()
    psc_key, psc = make_intermediate(ca_key, ca, "psc", psc_eku=True)
    precert = make_precert(psc_key, psc)
    result = attribute_bytes(*precert_entry(precert, _spki_sha256(ca), [_der(psc)]))
    assert result.verdict is Verdict.REFUTED
    assert Finding.PSC_NOT_CERTIFIED in result.findings


def test_an_issuer_key_hash_that_names_another_key_is_a_finding() -> None:
    """RFC6962§3.2¶8 and RFC9162§4.7¶4: the leaf's issuer_key_hash is the issuer's SPKI hash."""
    ca_key, ca = make_ca()
    _, elsewhere = make_ca()
    precert = make_precert(ca_key, ca)

    result = attribute_bytes(*precert_entry(precert, _spki_sha256(elsewhere), [_der(ca)]))

    assert result.verdict is Verdict.REFUTED
    assert result.findings == (Finding.ISSUER_KEY_HASH_MISMATCH,)
    assert result.claimed_issuer == _spki_sha256(elsewhere)
    assert Proof.SIGNATURE in result.proofs


def test_an_unsupported_signature_algorithm_is_unknown_not_refuted() -> None:
    """An algorithm pkix does not verify says nothing about who signed: UNKNOWN, never a finding."""
    ca_key, ca = make_ca()
    _, leaf = make_leaf(ca_key, ca)
    ecdsa_sha256 = bytes.fromhex("06082a8648ce3d040302")  # 1.2.840.10045.4.3.2
    unassigned = bytes.fromhex("06082a8648ce3d040309")  # 1.2.840.10045.4.3.9, assigned to nothing
    der = _der(leaf)
    assert (
        der.count(ecdsa_sha256) == 2
    )  # TBSCertificate.signature and Certificate.signatureAlgorithm
    leaf_input, extra = x509_entry(der.replace(ecdsa_sha256, unassigned), [_der(ca)])

    result = attribute_bytes(leaf_input, extra)

    assert result.verdict is Verdict.UNKNOWN
    assert result.findings == ()
    assert result.issuer_spki_sha256 is None
    assert any("unsupported" in reason for reason in result.reasons)


def test_a_key_the_policy_declines_is_unknown_not_refuted() -> None:
    """RSA-1024: `sigwire.verify.DEFAULT` declines it, so the default answer is UNKNOWN; `LEGACY` verifies it."""
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)  # noqa: S505 - the point of the test
    low, high = _window()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "rsa-1024 test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(low)
        .not_valid_after(high)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "weak.test")]))
        .issuer_name(ca.subject)
        .public_key(ec.generate_private_key(ec.SECP256R1()).public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(low)
        .not_valid_after(high)
        .sign(ca_key, hashes.SHA256())
    )
    leaf_input, extra = x509_entry(_der(leaf), [_der(ca)])

    declined = attribute_bytes(leaf_input, extra)
    assert declined.verdict is Verdict.UNKNOWN
    assert declined.findings == ()
    assert any("policy refused" in reason for reason in declined.reasons)
    legacy = attribute_bytes(leaf_input, extra, policy=sigwire.verify.LEGACY)
    assert legacy.verdict is Verdict.ATTRIBUTED
    assert legacy.issuer_spki_sha256 == _spki_sha256(ca)


def test_an_unparseable_chain_head_is_unknown() -> None:
    ca_key, ca = make_ca()
    _, leaf = make_leaf(ca_key, ca)
    result = attribute_bytes(*x509_entry(_der(leaf), [b"\x30\x03\x02\x01\x00"]))
    assert result.verdict is Verdict.UNKNOWN
    assert result.findings == ()


def test_every_link_of_a_good_chain_verifies() -> None:
    """RFC6962§3.1¶15: "Each following certificate MUST directly certify the one preceding it"."""
    root_key, root = make_ca()
    mid_key, mid = make_intermediate(root_key, root, "intermediate")
    _, leaf = make_leaf(mid_key, mid)

    result = attribute_bytes(*x509_entry(_der(leaf), [_der(mid), _der(root)]))

    assert result.verdict is Verdict.ATTRIBUTED
    assert [(link.index, link.status) for link in result.chain_links] == [(0, LinkStatus.VERIFIED)]
    assert result.link_findings == ()


def test_a_broken_link_deeper_in_the_chain_is_a_finding_with_its_index() -> None:
    """RFC6962§3.1¶15, ¶17 and RFC9162§11.3¶1: chain[2] does not certify chain[1], so link 1 is broken.

    The entry is still attributed to chain[0], whose key verifies it (RFC9162§5.6¶6): the broken link is reported
    beside the verdict, in `chain_links`, and never decides it.
    """
    _, root = make_ca()
    stranger_key, stranger = make_ca()
    upper_key, upper = make_intermediate(stranger_key, stranger, "upper")  # not certified by root
    lower_key, lower = make_intermediate(upper_key, upper, "lower")
    _, leaf = make_leaf(lower_key, lower)

    result = attribute_bytes(*x509_entry(_der(leaf), [_der(lower), _der(upper), _der(root)]))

    assert result.verdict is Verdict.ATTRIBUTED
    assert result.issuer_spki_sha256 == _spki_sha256(lower)
    assert result.findings == ()
    assert [(link.index, link.status) for link in result.chain_links] == [
        (0, LinkStatus.VERIFIED),
        (1, LinkStatus.BROKEN),
    ]
    assert result.link_findings == ((1, Finding.CHAIN_LINK_BROKEN),)
    assert "chain[2]'s key does not verify chain[1]" in result.chain_links[1].reason
    assert "broken-links=1" in result.summary()


def test_an_unverifiable_link_is_unknown_never_broken() -> None:
    """A link whose issuer no reader can frame, or whose key the policy declines, says nothing either way."""
    root_key, root = make_ca()
    mid_key, mid = make_intermediate(root_key, root, "intermediate")
    _, leaf = make_leaf(mid_key, mid)

    result = attribute_bytes(*x509_entry(_der(leaf), [_der(mid), b"\x30\x03\x02\x01\x00"]))

    assert result.verdict is Verdict.ATTRIBUTED
    assert [(link.index, link.status) for link in result.chain_links] == [(0, LinkStatus.UNKNOWN)]
    assert result.link_findings == ()
    assert "chain[1] could not be framed" in result.chain_links[0].reason


def test_a_psc_heading_an_x509_entry_is_a_finding() -> None:
    """RFC6962§3.1¶2: a Precertificate Signing Certificate signs precertificates, never a final certificate."""
    ca_key, ca = make_ca()
    psc_key, psc = make_intermediate(ca_key, ca, "psc", psc_eku=True)
    _, leaf = make_leaf(psc_key, psc)

    result = attribute_bytes(*x509_entry(_der(leaf), [_der(psc), _der(ca)]))

    assert result.verdict is Verdict.REFUTED
    assert result.findings == (Finding.PSC_HEADS_X509_ENTRY,)
    assert Proof.SIGNATURE in result.proofs  # the PSC's key did sign it; that is the misuse
    assert result.claimed_issuer == _spki_sha256(psc)
    assert [link.status for link in result.chain_links] == [LinkStatus.VERIFIED]


def test_a_certificate_framed_only_as_ber_still_verifies_over_its_stored_octets() -> None:
    """Trust model I3: the signature covers the TBS octets the log stored, whatever their spelling.

    The TBSCertificate here carries a non-minimal length, so only the BER reader frames it and pkix's
    `check_signature_with_spki` (which frames the TBS as DER) declines it; the same check over the same octets
    then runs through `check_signed_data`, and the entry is attributed.
    """
    ca_key, ca = make_ca()
    _, leaf = make_leaf(ca_key, ca)
    tbs = leaf.tbs_certificate_bytes
    assert tbs[:2] == b"\x30\x81"  # one length octet after 0x81
    ber_tbs = b"\x30\x82\x00" + tbs[2:]  # the same content, the length spelled in two octets
    signature = ca_key.sign(ber_tbs, ec.ECDSA(hashes.SHA256()))
    algorithm = bytes.fromhex(
        "300a06082a8648ce3d040302"
    )  # ecdsa-with-SHA256, as cryptography spells it
    bit_string = b"\x03" + _der_length(len(signature) + 1) + b"\x00" + signature
    body = ber_tbs + algorithm + bit_string
    certificate = b"\x30" + _der_length(len(body)) + body

    result = attribute_bytes(*x509_entry(certificate, [_der(ca)]))

    assert result.verdict is Verdict.ATTRIBUTED
    assert result.issuer_spki_sha256 == _spki_sha256(ca)


def _der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(octets)]) + octets


def test_the_proved_corpus_attributes_without_a_single_finding() -> None:
    """Measured over tests/fixtures/entry-corpus.json (238 entries, two logs) on 2026-11-14.

    Under the default signature policy 225 attribute and 13 are UNKNOWN: precerts whose Precertificate Signing
    Certificate is signed with SHA-1, which `sigwire.verify.DEFAULT` declines. Under `LEGACY` all 238 attribute.
    No entry is refuted: the production logs present chains that certify what they logged.

    Chain links (RFC6962§3.1¶15, ¶17): 246 links over the 238 entries (220 one-link chains, 13 two-link, 5 with a
    single certificate). Under `LEGACY` all 246 verify; under the default policy 3 verify and 243 are UNKNOWN,
    because the issuers' certificates are signed with SHA-1 RSA, which `DEFAULT` declines. None is broken.
    """
    corpus = json.loads(
        (pathlib.Path(__file__).parent / "fixtures" / "entry-corpus.json").read_text("utf-8")
    )
    entries = [
        (base64.b64decode(entry["leaf_input"]), base64.b64decode(entry["extra_data"]))
        for log in corpus["logs"]
        for entry in log["entries"]
    ]
    default = [attribute_bytes(leaf, extra) for leaf, extra in entries]
    legacy = [attribute_bytes(leaf, extra, policy=sigwire.verify.LEGACY) for leaf, extra in entries]

    assert len(entries) == 238
    assert sum(r.verdict is Verdict.ATTRIBUTED for r in default) == 225
    assert sum(r.verdict is Verdict.UNKNOWN for r in default) == 13
    assert all(r.verdict is Verdict.ATTRIBUTED for r in legacy)
    assert not any(r.findings for r in default + legacy)
    psc_attributed = [r for r in legacy if Proof.PSC_CERTIFIED in r.proofs]
    assert len(psc_attributed) == 13
    assert all(
        r.issuer_spki_sha256 == r.claimed_issuer for r in legacy if r.entry_type == "precert"
    )
    default_links = [link.status for r in default for link in r.chain_links]
    legacy_links = [link.status for r in legacy for link in r.chain_links]
    assert len(default_links) == len(legacy_links) == 246
    assert default_links.count(LinkStatus.VERIFIED) == 3
    assert default_links.count(LinkStatus.UNKNOWN) == 243
    assert all(status is LinkStatus.VERIFIED for status in legacy_links)
    assert not any(r.link_findings for r in default + legacy)
