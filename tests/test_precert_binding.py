"""`cl.precert-signed-facts` and `cl.precert-binding`: a precert's facts are the leaf's, and its stored copy is checked.

RFC6962§3.2¶9: the leaf's `tbs_certificate` is the precertificate's TBSCertificate "without the signature and
the poison extension", with the issuer and the Authority Key Identifier rewritten to the final issuer's when a
Precertificate Signing Certificate (EKU 1.3.6.1.4.1.11129.2.4.4, RFC6962§3.1¶2) signed it. RFC9162§3.2¶3 is
the version 2 statement of the same identity. The production half of this file runs every precert in
`tests/fixtures/entry-corpus.json`, thirteen of which were signed by a Precertificate Signing Certificate.
The synthetic half builds CAs, a Precertificate Signing Certificate and precertificates with `cryptography`'s
builders, because production has no entry whose stored copy disagrees with its leaf.
"""

from __future__ import annotations

import base64
import dataclasses
import datetime
import hashlib

from _support import a_receipt
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ctspy import certscan
from ctspy import entry as ctentry
from test_entries import CORPUS, record_from

from certledger import EntryRecord, EntryStore
from certledger.hostevidence import evidence
from certledger.names import NameIndex
from certledger.precert import bind_precertificate

PSC_EKU = x509.ObjectIdentifier(certscan.PRECERT_SIGNING_OID)
NOT_BEFORE = datetime.datetime(2026, 1, 1, tzinfo=datetime.UTC)
NOT_AFTER = datetime.datetime(2026, 4, 1, tzinfo=datetime.UTC)


def _name(common: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, common)])


def _der(certificate: x509.Certificate) -> bytes:
    return certificate.public_bytes(serialization.Encoding.DER)


def _spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


@dataclasses.dataclass
class Pki:
    root_key: ec.EllipticCurvePrivateKey
    root: x509.Certificate
    psc_key: ec.EllipticCurvePrivateKey
    psc: x509.Certificate
    leaf_key: ec.EllipticCurvePrivateKey


def _pki(*, psc_eku: bool = True) -> Pki:
    root_key = ec.generate_private_key(ec.SECP256R1())
    root = (
        x509.CertificateBuilder()
        .subject_name(_name("Test CA"))
        .issuer_name(_name("Test CA"))
        .public_key(root_key.public_key())
        .serial_number(1)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.SubjectKeyIdentifier.from_public_key(root_key.public_key()), critical=False
        )
        .sign(root_key, hashes.SHA256())
    )
    psc_key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name("Test CA Precertificate Signing"))
        .issuer_name(root.subject)
        .public_key(psc_key.public_key())
        .serial_number(2)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(root_key.public_key()),
            critical=False,
        )
    )
    if psc_eku:
        builder = builder.add_extension(x509.ExtendedKeyUsage([PSC_EKU]), critical=False)
    psc = builder.sign(root_key, hashes.SHA256())
    return Pki(root_key, root, psc_key, psc, ec.generate_private_key(ec.SECP256R1()))


def _precert(
    pki: Pki,
    *,
    host: str,
    issuer: x509.Name,
    aki_key: ec.EllipticCurvePrivateKey,
    signer: ec.EllipticCurvePrivateKey,
) -> bytes:
    return _der(
        x509.CertificateBuilder()
        .subject_name(_name(host))
        .issuer_name(issuer)
        .public_key(pki.leaf_key.public_key())
        .serial_number(0x5EED)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_AFTER)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(aki_key.public_key()),
            critical=False,
        )
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), critical=False)
        .add_extension(x509.PrecertPoison(), critical=True)
        .sign(signer, hashes.SHA256())
    )


def _by_ca(pki: Pki, host: str) -> bytes:
    """A precertificate the final CA signed itself: its TBS, poison removed, is what the leaf carries."""
    return _precert(
        pki, host=host, issuer=pki.root.subject, aki_key=pki.root_key, signer=pki.root_key
    )


def _by_psc(pki: Pki, host: str) -> bytes:
    """The same precertificate signed by the Precertificate Signing Certificate: issuer and AKI are the PSC's."""
    return _precert(pki, host=host, issuer=pki.psc.subject, aki_key=pki.psc_key, signer=pki.psc_key)


def _leaf(issuer_key_hash: bytes, tbs: bytes) -> bytes:
    """A version-1 precert MerkleTreeLeaf (RFC6962§3.4), by hand: the codec under test is not used."""
    return (
        bytes([0, 0])
        + (0).to_bytes(8, "big")
        + (1).to_bytes(2, "big")
        + issuer_key_hash
        + len(tbs).to_bytes(3, "big")
        + tbs
        + (0).to_bytes(2, "big")
    )


def _extra(precertificate: bytes, chain: tuple[bytes, ...]) -> bytes:
    """A PrecertChainEntry (RFC6962§3.1¶11), which is what `extra_data` holds for a precert (section 4.6)."""
    body = b"".join(len(item).to_bytes(3, "big") + item for item in chain)
    return (
        len(precertificate).to_bytes(3, "big")
        + precertificate
        + len(body).to_bytes(3, "big")
        + body
    )


def _record(pki: Pki, signed_tbs: bytes, stored: bytes, chain: tuple[bytes, ...]) -> EntryRecord:
    return EntryRecord.from_bytes(
        log_id=b"\x0b" * 32,
        index=0,
        leaf_input=_leaf(hashlib.sha256(_spki(pki.root_key)).digest(), signed_tbs),
        extra_data=_extra(stored, chain),
        receipt=a_receipt(),
    )


def test_a_stored_precertificate_whose_tbs_differs_from_the_leaf_is_not_indexed() -> None:
    """The log signed `real.example`; the unsigned copy beside it says `forged.example`. Only the first counts.

    The binding is a finding on the record (`mismatch`), not an exception, and nothing the store indexes or
    publishes comes from the stored copy: the name index, the subject key and the host-evidence row all
    read the leaf's TBSCertificate (trust model I2).
    """
    pki = _pki()
    signed = certscan.precert_tbs(_by_ca(pki, "real.example"))
    forged_key = ec.generate_private_key(ec.SECP256R1())
    forged_pki = dataclasses.replace(pki, leaf_key=forged_key)
    stored = _by_ca(forged_pki, "forged.example")
    record = _record(pki, signed, stored, (_der(pki.root),))

    assert record.precert_binding is not None
    assert record.precert_binding.status == "mismatch"
    assert record.certificate == stored, "the stored precertificate is kept, as raw bytes"
    assert record.identity == hashlib.sha256(signed).digest()
    assert record.subject_spki_sha256 == hashlib.sha256(_spki(pki.leaf_key)).digest()
    assert record.ca is False

    store = EntryStore()
    store.add(record)
    index = NameIndex(store)
    assert index.by_name("forged.example") == {}
    assert list(index.by_name("real.example")) == [record.identity]

    forged_row = evidence("forged.example", index, store, {}).row
    assert forged_row["answer"]["exact"]["certificate_count"] == 0
    real_row = evidence("real.example", index, store, {}).row
    assert real_row["answer"]["exact"]["certificate_count"] == 1
    assert real_row["answer"]["exact"]["precert_binding_mismatches"] == 1
    assert real_row["answer"]["exact"]["first_not_before"] == NOT_BEFORE.isoformat()


def test_a_precertificate_the_ca_signed_itself_is_bound_exactly() -> None:
    pki = _pki()
    precertificate = _by_ca(pki, "a.example")
    record = _record(pki, certscan.precert_tbs(precertificate), precertificate, (_der(pki.root),))
    assert record.precert_binding is not None
    assert record.precert_binding.status == "bound"
    assert record.precert_binding.bound


def test_the_psc_rewrite_is_tolerated_and_nothing_else_is() -> None:
    """RFC6962§3.2¶9: issuer and AKI may differ, when chain[0] is a Precertificate Signing Certificate."""
    pki = _pki()
    signed = certscan.precert_tbs(_by_ca(pki, "a.example"))
    stored = _by_psc(pki, "a.example")
    chain = (_der(pki.psc), _der(pki.root))

    assert bind_precertificate(stored, signed, chain).status == "bound-psc-rewrite"
    # The same rewrite with no certificate to confirm it is unknown, never bound and never a mismatch.
    assert bind_precertificate(stored, signed, ()).status == "unverified"
    # chain[0] without the Certificate Transparency EKU is not a Precertificate Signing Certificate.
    plain = _pki(psc_eku=False)
    plain = dataclasses.replace(plain, leaf_key=pki.leaf_key)
    stored_plain = _by_psc(plain, "a.example")
    signed_plain = certscan.precert_tbs(_by_ca(plain, "a.example"))
    assert (
        bind_precertificate(stored_plain, signed_plain, (_der(plain.psc), _der(plain.root))).status
        == "mismatch"
    )
    # Any other difference beside the rewrite: a different name.
    other = certscan.precert_tbs(_by_ca(pki, "b.example"))
    assert bind_precertificate(stored, other, chain).status == "mismatch"
    # The leaf's AKI must be the final issuer's, which is the PSC's own AKI, not some other key's.
    stranger = ec.generate_private_key(ec.SECP256R1())
    wrong_aki = certscan.precert_tbs(
        _precert(
            pki,
            host="a.example",
            issuer=pki.root.subject,
            aki_key=stranger,
            signer=pki.root_key,
        )
    )
    assert bind_precertificate(stored, wrong_aki, chain).status == "mismatch"


def test_a_stored_certificate_that_is_not_a_precertificate_or_not_a_certificate_is_a_finding() -> (
    None
):
    pki = _pki()
    signed = certscan.precert_tbs(_by_ca(pki, "a.example"))
    assert bind_precertificate(_der(pki.root), signed, ()).status == "mismatch"
    assert bind_precertificate(b"\x30\x03\x01", signed, ()).status == "unreadable"
    # A framed SEQUENCE that is not a certificate: ctspy stores it, and nothing can be compared with it.
    record = _record(pki, signed, b"\x30\x03\x02\x01\x00", ())
    assert record.precert_binding is not None
    assert record.precert_binding.status == "unreadable"
    assert record.subject_spki_sha256 == hashlib.sha256(_spki(pki.leaf_key)).digest()


def test_every_production_precert_is_bound_including_the_thirteen_psc_rewrites() -> None:
    """The corpus: every precert binds, and the 13 signed by a Precertificate Signing Certificate need the
    rewrite. Their signed facts equal what the stored copy says, so no production name moves."""
    statuses: dict[str, int] = {}
    for log in CORPUS["logs"]:
        log_id = bytes.fromhex(log["head"]["log_id"])
        for entry in log["entries"]:
            record = record_from(entry, log["origin"], log_id)
            if record.entry_type != "precert":
                assert record.precert_binding is None
                continue
            assert record.precert_binding is not None
            statuses[record.precert_binding.status] = (
                statuses.get(record.precert_binding.status, 0) + 1
            )
            leaf = ctentry.MerkleTreeLeaf.parse(base64.b64decode(entry["leaf_input"]))
            signed = leaf.entry.entry
            assert isinstance(signed, ctentry.PrecertEntry)
            view = record.signed_certificate()
            assert view is not None
            assert view.tbs_certificate == signed.tbs_certificate
    assert statuses.get("bound-psc-rewrite") == 13, statuses
    assert set(statuses) == {"bound", "bound-psc-rewrite"}, statuses
