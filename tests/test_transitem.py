"""`cl.v2-transitem`, `cl.v2-sct`, `cl.v2-transparency-info`: RFC 9162 TransItems, v2 SCTs and 1.3.101.75.

Entirely synthetic, because no deployed log speaks v2: two throwaway logs (one v2, one v1), one throwaway CA,
and certificates built with the `cryptography` builder carrying 1.3.101.75 as an `UnrecognizedExtension`.
The certificates are issued the way RFC9162 Appendix A¶4 describes, so the v2 SCT is signed before the v1
precertificate exists and the v1 log signs over a TBS that already holds the v2 SCT.
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass

import pytest
from asn1core import encode_length, encode_oid
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID
from ctspy import certscan, merkle
from ctspy import sct as ctsct
from ctspy.ecdsa import EcdsaKey, verify_sha256
from ctspy.entry import MerkleTreeLeaf, PrecertEntry, TimestampedEntry
from ctspy.sth import SignedTreeHeadV2, TreeHeadDataV2
from ctspy.transcript import Writer

from certledger.transitem import (
    CONSISTENCY_PROOF_V2,
    INCLUSION_PROOF_V2,
    PRECERT_ENTRY_V2,
    PRECERT_SCT_V2,
    SIGNED_TREE_HEAD_V2,
    X509_ENTRY_V2,
    X509_SCT_V2,
    CertificateEntryV2,
    ConsistencyProofV2,
    InclusionProofV2,
    SctV2,
    TransItemError,
    certificate_transparency_information,
    encode_transitem,
    encode_transitem_list,
    parse_leaf_v2,
    parse_transitem,
    parse_transitem_list,
    parse_transparency_information,
    require_sct,
    single_response_transparency_information,
    v2_precert_tbs,
    verify_consistency_v2,
    verify_inclusion_v2,
    verify_sct_v2,
)

TI_OID = x509.ObjectIdentifier("1.3.101.75")
V1_SCT_OID = x509.ObjectIdentifier(certscan.SCT_OID)
NOT_BEFORE = datetime.datetime(2026, 11, 1, tzinfo=datetime.UTC)
V2_TIMESTAMP = 1_763_000_000_000
V1_TIMESTAMP = 1_763_000_000_500
# A v2 log's ID is the content octets of its OID (RFC9162§4.4¶1); this arc is a test value.
V2_LOG_ID = encode_oid((1, 3, 6, 1, 4, 1, 32473, 1, 9162))
NO_EXTENSIONS = b"\x00\x00"


def _octet_string(content: bytes) -> bytes:
    return b"\x04" + encode_length(len(content)) + content


def _tlv(tag: int, content: bytes) -> bytes:
    return bytes([tag]) + encode_length(len(content)) + content


def _spki(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


@dataclass(frozen=True)
class World:
    ca_key: ec.EllipticCurvePrivateKey
    ca_der: bytes
    ca_spki: bytes
    leaf_key: ec.EllipticCurvePrivateKey
    v2_key: ec.EllipticCurvePrivateKey
    v1_key: ec.EllipticCurvePrivateKey

    def certificate(self, *extra: x509.ExtensionType, critical_ti: bool = False) -> bytes:
        """One leaf, deterministic in everything but its signature, with `extra` appended in order."""
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "v2.example.test")])
        ca_name = x509.load_der_x509_certificate(self.ca_der).subject
        builder = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(ca_name)
            .public_key(self.leaf_key.public_key())
            .serial_number(0x9162)
            .not_valid_before(NOT_BEFORE)
            .not_valid_after(NOT_BEFORE + datetime.timedelta(days=90))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.SubjectAlternativeName([x509.DNSName("v2.example.test")]), critical=False
            )
        )
        for extension in extra:
            critical = critical_ti and extension.oid == TI_OID
            builder = builder.add_extension(extension, critical=critical)
        return builder.sign(self.ca_key, hashes.SHA256()).public_bytes(serialization.Encoding.DER)

    def v2_sct(self, versioned_type: int, tbs: bytes, timestamp: int = V2_TIMESTAMP) -> bytes:
        """A v2 SCT TransItem, signed over the entry TransItem of RFC9162§4.8¶6."""
        entry_type = PRECERT_ENTRY_V2 if versioned_type == PRECERT_SCT_V2 else X509_ENTRY_V2
        entry = CertificateEntryV2(
            timestamp, hashlib.sha256(self.ca_spki).digest(), tbs, NO_EXTENSIONS
        )
        message = encode_transitem(entry_type, entry.transcript())
        signature = self.v2_key.sign(message, ec.ECDSA(hashes.SHA256()))
        body = SctV2(V2_LOG_ID, timestamp, NO_EXTENSIONS, signature)
        return encode_transitem(versioned_type, body.transcript())

    def v1_sct_list(self, tbs: bytes) -> bytes:
        """A v1 SignedCertificateTimestampList over a precert entry for `tbs` (RFC 6962 section 3.2)."""
        entry = TimestampedEntry(
            V1_TIMESTAMP, PrecertEntry(hashlib.sha256(self.ca_spki).digest(), tbs), b""
        )
        leaf = MerkleTreeLeaf(raw=b"", version=0, leaf_type=0, entry=entry)
        signature = self.v1_key.sign(leaf.sct_transcript(), ec.ECDSA(hashes.SHA256()))
        log_id = hashlib.sha256(_spki(self.v1_key)).digest()
        one = (
            Writer()
            .uint8(0)
            .raw(log_id)
            .uint64(V1_TIMESTAMP)
            .opaque(b"", length_bytes=2, minimum=0, maximum=0xFFFF)
            .uint8(4)
            .uint8(3)
            .opaque(signature, length_bytes=2, minimum=1, maximum=0xFFFF)
            .build()
        )
        inner = Writer().opaque(one, length_bytes=2, minimum=1, maximum=0xFFFF).build()
        return Writer().opaque(inner, length_bytes=2, minimum=1, maximum=0xFFFF).build()

    def v2_key_params(self) -> EcdsaKey:
        return EcdsaKey.from_spki(_spki(self.v2_key))


@pytest.fixture(scope="module")
def world() -> World:
    ca_key = ec.generate_private_key(ec.SECP256R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "v2 test CA")])
    ca = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(1)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(ca_key, hashes.SHA256())
    )
    return World(
        ca_key=ca_key,
        ca_der=ca.public_bytes(serialization.Encoding.DER),
        ca_spki=_spki(ca_key),
        leaf_key=ec.generate_private_key(ec.SECP256R1()),
        v2_key=ec.generate_private_key(ec.SECP256R1()),
        v1_key=ec.generate_private_key(ec.SECP256R1()),
    )


def _transparency_extension(items: list[bytes]) -> x509.UnrecognizedExtension:
    """1.3.101.75 double-wrapped as RFC9162§7.1¶1 requires; the builder adds the extnValue layer."""
    return x509.UnrecognizedExtension(TI_OID, _octet_string(encode_transitem_list(items)))


def _tbs(certificate: bytes) -> bytes:
    return certscan.split_certificate(certificate)[0]


# --- cl.v2-sct ----------------------------------------------------------------------------------------


def test_a_v2_sct_beside_v1_verifies_over_a_tbs_without_both_extensions(world: World) -> None:
    """RFC9162§8.1.2¶3 for the v2 SCT, RFC 6962 section 3.2 for the v1 one, issued as Appendix A¶4 says."""
    # Step 1: the v2 log signs the TBS with neither SCT extension.
    tbs_v2 = _tbs(world.certificate())
    sct_item = world.v2_sct(PRECERT_SCT_V2, tbs_v2)
    transparency = _transparency_extension([sct_item])
    # Steps 2-3: the v2 SCT is embedded, and that TBS is what the v1 log signs.
    tbs_v1 = _tbs(world.certificate(transparency))
    v1_list = world.v1_sct_list(tbs_v1)
    v1_extension = x509.UnrecognizedExtension(V1_SCT_OID, _octet_string(v1_list))
    # Steps 4-5: the final certificate carries both.
    final = world.certificate(transparency, v1_extension)

    assert v2_precert_tbs(final) == tbs_v2
    # A v1 reconstruction removes only the v1 extension and keeps 1.3.101.75 (Appendix A).
    assert certscan.tbs_without_sct(final) == tbs_v1
    assert tbs_v1 != tbs_v2

    info = certificate_transparency_information(final)
    assert info is not None
    assert info.findings == ()
    (item,) = info.items.scts
    check = verify_sct_v2(
        item,
        certificate=final,
        issuer_spki=world.ca_spki,
        log_id=V2_LOG_ID,
        log_key=world.v2_key_params(),
    )
    assert check.verified is True, check.reason

    v1_key = EcdsaKey.from_spki(_spki(world.v1_key))
    (v1_result,) = ctsct.verify_embedded([final, world.ca_der], {v1_key.log_id: v1_key})
    assert v1_result.verified is True, v1_result.reason

    # The other direction: the v2 signature does not cover the v1 reconstruction, which still holds 1.3.101.75.
    sct = item.body
    assert isinstance(sct, SctV2)
    wrong = CertificateEntryV2(
        sct.timestamp, hashlib.sha256(world.ca_spki).digest(), tbs_v1, sct.sct_extensions
    )
    message = encode_transitem(PRECERT_ENTRY_V2, wrong.transcript())
    assert not verify_sha256(world.v2_key_params(), message, sct.signature)


def test_an_x509_sct_v2_verifies_over_the_unmodified_tbs(world: World) -> None:
    """RFC9162§8.1.2¶1: an x509_sct_v2 (delivered by TLS or OCSP) covers the certificate's own TBS."""
    certificate = world.certificate()
    item = parse_transitem(world.v2_sct(X509_SCT_V2, _tbs(certificate)))
    key = world.v2_key_params()
    check = verify_sct_v2(
        item, certificate=certificate, issuer_spki=world.ca_spki, log_id=V2_LOG_ID, log_key=key
    )
    assert check.verified is True
    # The same signature presented as a precert_sct_v2 is a different signature input (RFC9162§4.8¶6).
    swapped = parse_transitem(encode_transitem(PRECERT_SCT_V2, item.raw[2:]))
    check = verify_sct_v2(
        swapped, certificate=certificate, issuer_spki=world.ca_spki, log_id=V2_LOG_ID, log_key=key
    )
    assert check.verified is False


def test_a_v2_sct_is_refuted_or_undecided_but_never_raises(world: World) -> None:
    certificate = world.certificate()
    good = parse_transitem(world.v2_sct(X509_SCT_V2, _tbs(certificate)))
    sct = good.body
    assert isinstance(sct, SctV2)
    key = world.v2_key_params()

    forged = SctV2(sct.log_id, sct.timestamp + 1, sct.sct_extensions, sct.signature)
    item = parse_transitem(encode_transitem(X509_SCT_V2, forged.transcript()))
    result = verify_sct_v2(
        item, certificate=certificate, issuer_spki=world.ca_spki, log_id=V2_LOG_ID, log_key=key
    )
    assert result.verified is False

    # Another log's SCT: its parameters are not held, so it cannot be validated (RFC9162§8.1.3¶3).
    other = encode_oid((1, 3, 6, 1, 4, 1, 32473, 1, 1))
    result = verify_sct_v2(
        good, certificate=certificate, issuer_spki=world.ca_spki, log_id=other, log_key=key
    )
    assert result.verified is None

    # The wrong issuer is a different issuer_key_hash (RFC9162§4.7¶4), so it refutes.
    result = verify_sct_v2(
        good,
        certificate=certificate,
        issuer_spki=_spki(world.leaf_key),
        log_id=V2_LOG_ID,
        log_key=key,
    )
    assert result.verified is False

    # Not an SCT at all.
    proof = parse_transitem(
        encode_transitem(INCLUSION_PROOF_V2, InclusionProofV2(V2_LOG_ID, 1, 0, ()).transcript())
    )
    result = verify_sct_v2(
        proof, certificate=certificate, issuer_spki=world.ca_spki, log_id=V2_LOG_ID, log_key=key
    )
    assert result.verified is None


def test_reconstruction_refuses_when_the_two_extensions_are_all_there_is(world: World) -> None:
    """RFC 5280 Extensions is SIZE (1..MAX), so removing every extension leaves no encoding to guess."""
    lone = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "lone")]))
        .issuer_name(x509.load_der_x509_certificate(world.ca_der).subject)
        .public_key(world.leaf_key.public_key())
        .serial_number(7)
        .not_valid_before(NOT_BEFORE)
        .not_valid_after(NOT_BEFORE + datetime.timedelta(days=1))
        .add_extension(_transparency_extension([b"\xe0\x00"]), critical=False)
        .add_extension(
            x509.UnrecognizedExtension(V1_SCT_OID, _octet_string(b"\x00\x00")), critical=False
        )
        .sign(world.ca_key, hashes.SHA256())
        .public_bytes(serialization.Encoding.DER)
    )
    with pytest.raises(TransItemError) as caught:
        v2_precert_tbs(lone)
    assert caught.value.rule == "8.1.2"


# --- cl.v2-transitem ----------------------------------------------------------------------------------


def test_an_unknown_transitem_type_is_kept_opaque() -> None:
    """RFC9162§4.5¶2 reserves ranges and ¶6 lets later versions add types; neither may stop a reader."""
    for kind in (0x0000, 0x00FF, 0x0107, 0xE123, 0xF000, 0xFFFF):
        raw = kind.to_bytes(2, "big") + b"\xde\xad\xbe\xef"
        item = parse_transitem(raw)
        assert item.raw == raw
        assert item.versioned_type == kind
        assert item.body is None
        assert item.defect is None
        assert not item.known
        assert item.name.startswith("unknown(")


def test_a_malformed_known_body_is_a_defect_not_an_exception() -> None:
    truncated = parse_transitem(b"\x01\x02\x05")
    assert truncated.name == "x509_sct_v2"
    assert truncated.body is None
    assert truncated.defect
    assert truncated.is_sct
    trailing = SctV2(V2_LOG_ID, 1, NO_EXTENSIONS, b"\x30").transcript() + b"\x00"
    assert parse_transitem(encode_transitem(X509_SCT_V2, trailing)).defect
    assert parse_transitem(b"\x01").defect
    # issuer_key_hash MUST be HASH_SIZE (RFC9162§4.7¶4).
    short = (
        Writer()
        .uint64(1)
        .opaque(b"\x00" * 33, length_bytes=1, minimum=32, maximum=255)
        .opaque(b"\x30\x00", length_bytes=3, minimum=1, maximum=0xFFFFFF)
        .raw(NO_EXTENSIONS)
        .build()
    )
    assert "HASH_SIZE" in (parse_transitem(encode_transitem(X509_ENTRY_V2, short)).defect or "")


def test_sct_extensions_are_kept_byte_for_byte_and_their_order_is_enforced() -> None:
    """RFC9162§4.7¶6 copies the octets; RFC9162§4.8¶5 forbids duplicates and requires ascending order."""
    ordered = b"\x00\x0a" + b"\x00\x01\x00\x01\xaa" + b"\x00\x02\x00\x01\xbb"
    item = parse_transitem(
        encode_transitem(X509_SCT_V2, SctV2(V2_LOG_ID, 5, ordered, b"\x30").transcript())
    )
    assert isinstance(item.body, SctV2)
    assert item.body.sct_extensions == ordered
    assert item.body.transcript() == item.raw[2:]
    reversed_ = b"\x00\x0a" + b"\x00\x02\x00\x01\xbb" + b"\x00\x01\x00\x01\xaa"
    bad = parse_transitem(
        encode_transitem(X509_SCT_V2, SctV2(V2_LOG_ID, 5, reversed_, b"\x30").transcript())
    )
    assert bad.body is None
    assert bad.defect


def test_a_transitem_list_without_an_sct_item_is_refused() -> None:
    """RFC9162§6.4¶1: a TLS server MUST include an x509_sct_v2 or precert_sct_v2 in each TransItemList."""
    proof = encode_transitem(INCLUSION_PROOF_V2, InclusionProofV2(V2_LOG_ID, 1, 0, ()).transcript())
    unknown = b"\xe0\x00\x01"
    items = parse_transitem_list(encode_transitem_list([proof, unknown]))
    assert [item.name for item in items.items] == ["inclusion_proof_v2", "unknown(0xe000)"]
    with pytest.raises(TransItemError) as caught:
        require_sct(items)
    assert caught.value.rule == "6.4-sct-required"


def test_a_transitem_list_with_an_sct_passes_and_keeps_every_member(world: World) -> None:
    sct = world.v2_sct(PRECERT_SCT_V2, _tbs(world.certificate()))
    root = merkle.tree_hash([b"x"])
    head = TreeHeadDataV2(timestamp=V2_TIMESTAMP, tree_size=1, root_hash=root)
    signature = world.v2_key.sign(head.transcript(), ec.ECDSA(hashes.SHA256()))
    sth = encode_transitem(
        SIGNED_TREE_HEAD_V2,
        Writer()
        .opaque(V2_LOG_ID, length_bytes=1, minimum=2, maximum=127)
        .raw(head.transcript())
        .opaque(signature, length_bytes=2, minimum=1, maximum=0xFFFF)
        .build(),
    )
    unknown = b"\xf0\x01\x99"
    items = require_sct(parse_transitem_list(encode_transitem_list([unknown, sth, sct])))
    assert [item.name for item in items.items] == [
        "unknown(0xf001)",
        "signed_tree_head_v2",
        "precert_sct_v2",
    ]
    assert isinstance(items.items[1].body, SignedTreeHeadV2)
    assert items.items[1].body.tree_head.root_hash == root
    assert items.items[0].raw == unknown


def test_a_transitem_list_whose_framing_does_not_add_up_is_refused() -> None:
    """RFC9162§6.3¶2: `<1..2^16-1>` at both levels, and the lengths must fill the buffer exactly."""
    good = encode_transitem_list([b"\xe0\x00"])
    for bad in (b"\x00\x00", good + b"\x00", good[:-1], b"\x00\x03\x00\x00\x00"):
        with pytest.raises(TransItemError) as caught:
            parse_transitem_list(bad)
        assert caught.value.rule == "6.3-framing"


def test_an_inclusion_proof_transitem_verifies_against_a_supplied_root(world: World) -> None:
    """RFC9162§4.12¶2 parsed; the leaf is HASH(0x00 || TransItem) (RFC9162§4.7¶1), folded by ctspy.merkle."""
    entries = [
        encode_transitem(
            X509_ENTRY_V2,
            CertificateEntryV2(
                V2_TIMESTAMP + n, hashlib.sha256(world.ca_spki).digest(), b"\x30\x00", NO_EXTENSIONS
            ).transcript(),
        )
        for n in range(7)
    ]
    root = merkle.tree_hash(entries)
    index = 5
    proof = InclusionProofV2(V2_LOG_ID, 7, index, merkle.inclusion_path(index, entries))
    item = parse_transitem(encode_transitem(INCLUSION_PROOF_V2, proof.transcript()))
    assert item.body == proof

    check = verify_inclusion_v2(
        item, entry=entries[index], log_id=V2_LOG_ID, tree_size=7, root_hash=root
    )
    assert check.verified is True
    assert (
        verify_inclusion_v2(
            item, entry=entries[index - 1], log_id=V2_LOG_ID, tree_size=7, root_hash=root
        ).verified
        is False
    )
    assert (
        verify_inclusion_v2(
            item, entry=entries[index], log_id=V2_LOG_ID, tree_size=7, root_hash=b"\x00" * 32
        ).verified
        is False
    )
    # Another tree size or another log: nothing is said about this root.
    assert (
        verify_inclusion_v2(
            item, entry=entries[index], log_id=V2_LOG_ID, tree_size=8, root_hash=root
        ).verified
        is None
    )
    assert (
        verify_inclusion_v2(
            item, entry=entries[index], log_id=b"\x2b\x06", tree_size=7, root_hash=root
        ).verified
        is None
    )


def test_a_consistency_proof_transitem_verifies_between_two_roots() -> None:
    """RFC9162§4.11¶2 parsed and folded by ctspy.merkle (RFC9162 section 2.1.4.2)."""
    entries = [encode_transitem(X509_ENTRY_V2, bytes([n]) * 3) for n in range(9)]
    first = (5, merkle.tree_hash(entries[:5]))
    second = (9, merkle.tree_hash(entries))
    proof = ConsistencyProofV2(V2_LOG_ID, 5, 9, merkle.consistency_path(5, entries))
    item = parse_transitem(encode_transitem(CONSISTENCY_PROOF_V2, proof.transcript()))
    assert item.body == proof
    assert verify_consistency_v2(item, log_id=V2_LOG_ID, first=first, second=second).verified
    wrong = (5, merkle.tree_hash(entries[1:6]))
    assert (
        verify_consistency_v2(item, log_id=V2_LOG_ID, first=wrong, second=second).verified is False
    )
    assert (
        verify_consistency_v2(item, log_id=V2_LOG_ID, first=first, second=(10, second[1])).verified
        is None
    )


def test_a_node_hash_that_is_not_hash_size_is_a_defect() -> None:
    """RFC9162§4.9¶3: NodeHash MUST match HASH_SIZE."""
    body = (
        Writer()
        .opaque(V2_LOG_ID, length_bytes=1, minimum=2, maximum=127)
        .uint64(2)
        .uint64(0)
        .opaque(
            Writer().opaque(b"\x00" * 33, length_bytes=1, minimum=32, maximum=255).build(),
            length_bytes=2,
            minimum=0,
            maximum=0xFFFF,
        )
        .build()
    )
    item = parse_transitem(encode_transitem(INCLUSION_PROOF_V2, body))
    assert item.body is None
    assert "HASH_SIZE" in (item.defect or "")


# --- cl.v2-transparency-info --------------------------------------------------------------------------


def test_a_single_wrapped_transparency_extension_is_refused(world: World) -> None:
    """RFC9162§7.1¶1: the TransItemList MUST NOT be put in extnValue directly; it MUST be double-wrapped."""
    sct = world.v2_sct(PRECERT_SCT_V2, _tbs(world.certificate()))
    single = x509.UnrecognizedExtension(TI_OID, encode_transitem_list([sct]))
    certificate = world.certificate(single)
    with pytest.raises(TransItemError) as caught:
        certificate_transparency_information(certificate)
    assert caught.value.rule == "7.1-double-wrap"
    with pytest.raises(TransItemError):
        parse_transparency_information(encode_transitem_list([sct]))
    # An OCTET STRING with something after it is not "exactly one" either.
    with pytest.raises(TransItemError):
        parse_transparency_information(_octet_string(encode_transitem_list([sct])) + b"\x00")


def test_a_certificate_without_the_extension_has_no_transparency_information(world: World) -> None:
    assert certificate_transparency_information(world.certificate()) is None


def test_a_critical_transparency_extension_is_read_and_flagged(world: World) -> None:
    """RFC9162§7.1¶1: SHOULD be noncritical, so critical is a finding, not a refusal."""
    sct = world.v2_sct(PRECERT_SCT_V2, _tbs(world.certificate()))
    certificate = world.certificate(_transparency_extension([sct]), critical_ti=True)
    info = certificate_transparency_information(certificate)
    assert info is not None
    assert info.critical
    assert info.findings
    assert info.items.has_sct


def test_the_ocsp_single_extension_form_is_read(world: World) -> None:
    """RFC9162§7.1.1¶1 in RFC6960§4.2.1¶15's `singleExtensions [1] EXPLICIT Extensions`."""
    certificate = world.certificate()
    sct = world.v2_sct(X509_SCT_V2, _tbs(certificate))
    ti = _tlv(
        0x30,
        _tlv(0x06, encode_oid((1, 3, 101, 75)))
        + _octet_string(_octet_string(encode_transitem_list([sct]))),
    )
    other = _tlv(
        0x30, _tlv(0x06, encode_oid((1, 3, 6, 1, 5, 5, 7, 48, 1, 2))) + _octet_string(b"\x04\x00")
    )
    cert_id = _tlv(
        0x30,
        _tlv(0x30, _tlv(0x06, encode_oid((1, 3, 14, 3, 2, 26))) + b"\x05\x00")
        + _octet_string(b"\x11" * 20)
        + _octet_string(b"\x22" * 20)
        + _tlv(0x02, b"\x01"),
    )
    this_update = _tlv(0x18, b"20261114000000Z")
    single = _tlv(0x30, cert_id + b"\x80\x00" + this_update + _tlv(0xA1, _tlv(0x30, other + ti)))
    info = single_response_transparency_information(single)
    assert info is not None
    (item,) = info.items.scts
    check = verify_sct_v2(
        item,
        certificate=certificate,
        issuer_spki=world.ca_spki,
        log_id=V2_LOG_ID,
        log_key=world.v2_key_params(),
    )
    assert check.verified is True

    without = _tlv(0x30, cert_id + b"\x80\x00" + this_update)
    assert single_response_transparency_information(without) is None

    flat = _tlv(
        0x30,
        _tlv(0x06, encode_oid((1, 3, 101, 75))) + _octet_string(encode_transitem_list([sct])),
    )
    with pytest.raises(TransItemError) as caught:
        single_response_transparency_information(
            _tlv(0x30, cert_id + b"\x80\x00" + this_update + _tlv(0xA1, _tlv(0x30, flat)))
        )
    assert caught.value.rule == "7.1-double-wrap"


def test_a_v2_leaf_is_hashed_over_its_exact_transitem_and_classified() -> None:
    """RFC9162§4.7¶1-¶2: a leaf is HASH(0x00 || TransItem) of an x509_entry_v2 or precert_entry_v2 over a
    TimestampedCertificateEntryDataV2. RFC9162§5.6¶3: a v1 or non-entry leaf is a finding, an unknown type
    is opaque and not one, and every leaf is hashed as served.
    """
    entry = CertificateEntryV2(V2_TIMESTAMP, hashlib.sha256(b"issuer spki").digest(), b"\x30\x00")
    for kind, name in ((X509_ENTRY_V2, "x509_entry_v2"), (PRECERT_ENTRY_V2, "precert_entry_v2")):
        raw = encode_transitem(kind, entry.transcript())
        leaf = parse_leaf_v2(raw)
        assert leaf.kind == name
        assert leaf.finding is None
        assert leaf.entry == entry
        assert leaf.leaf_hash == merkle.leaf_hash(raw) == hashlib.sha256(b"\x00" + raw).digest()

    # A v1 MerkleTreeLeaf (Version v1(0), timestamped_entry(0)) lands in reserved_rfc6962 (RFC9162§4.5¶2).
    v1 = b"\x00\x00" + V1_TIMESTAMP.to_bytes(8, "big") + b"\x00\x00\x00\x00\x02\x30\x00\x00\x00"
    assert parse_leaf_v2(v1).kind == "v1"
    assert "MUST be v2" in (parse_leaf_v2(v1).finding or "")
    assert parse_leaf_v2(v1).leaf_hash == merkle.leaf_hash(v1)

    sct = encode_transitem(X509_SCT_V2, SctV2(V2_LOG_ID, 1, NO_EXTENSIONS, b"\x30").transcript())
    assert parse_leaf_v2(sct).kind == "not-entry"
    assert parse_leaf_v2(sct).finding

    for raw in (b"\x01\x07\xab", b"\xe0\x00", b"\xff\xff\x01"):
        unknown = parse_leaf_v2(raw)
        assert (unknown.kind, unknown.finding, unknown.entry) == ("opaque", None, None)
        assert unknown.leaf_hash == merkle.leaf_hash(raw)

    broken = parse_leaf_v2(encode_transitem(X509_ENTRY_V2, b"\x00"))
    assert broken.kind == "malformed"
    assert broken.finding
    assert parse_leaf_v2(b"\x01").kind == "unframed"
