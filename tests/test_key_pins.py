"""Which log keys are pinned, and what happens when one is not.

`cl.key-pins` (RFC 9162 section 4.1 "Public Key", section 4.4 "Log ID"). The trust model is blunt
about this (I2): authenticity arrives only as a log signature over a pinned key, and "a key
discovered on the path being verified is never a substitute". The test the roadmap names is
`test_unknown_key_is_rejected`, and the interesting part of it is not the happy path - it is that an
unpinned log produces a refusal rather than a fallback.

`keys/pins.toml` in the package ships empty. The pins used here come from
`tests/fixtures/log-pins.toml`: the real keys of two Google logs, read from Chrome's CT log list
v96.2 on 2026-11-05, which is test material and not a deployment decision - trust model section 8
reserves key decisions for a named human, and section 6 names the failure mode of getting that
backwards ("a poorly-anchored first pin").
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import json
import pathlib
import re
from collections.abc import Callable
from pathlib import Path

import pytest
from _support import ephemeral_log, sign_v1_head, write_pins
from asn1core import encode_oid, parse_oid_string
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from ctspy.errors import VerificationError
from ctspy.sth import (
    SIGNED_TREE_HEAD_V2,
    SignedTreeHeadV1,
    SignedTreeHeadV2,
    TreeHeadDataV2,
    parse_sth_transitem,
)
from ctspy.transcript import Writer

from certledger.keys import (
    ECDSA_P256,
    ED25519,
    RSA,
    KeyRing,
    PinProblem,
    UnknownLogKey,
    verify_sth,
)

FIXTURES = pathlib.Path(__file__).parent / "fixtures"
PACKAGE_PINS = pathlib.Path(__file__).parents[1] / "keys" / "pins.toml"


@pytest.fixture(scope="module")
def production_ring() -> KeyRing:
    return KeyRing.load(FIXTURES / "log-pins.toml")


def test_the_shipped_pin_ring_is_empty_until_a_human_decides() -> None:
    """Mirrors the phase-0 rule for TLS anchors: shipped empty, with the reason written down."""
    ring = KeyRing.load(PACKAGE_PINS)
    assert ring.pins == ()


def test_a_real_log_key_verifies_a_real_sth_from_that_log(production_ring: KeyRing) -> None:
    document = json.loads((FIXTURES / "production-sth.json").read_text(encoding="utf-8"))
    origin = "https://ct.googleapis.com/logs/eu1/xenon2026h2/"
    for body in document["responses"]:
        pin = verify_sth(SignedTreeHeadV1.from_v1_json(body), production_ring, origin=origin)
        assert pin.description == "Google Xenon2026h2"


def test_unknown_key_is_rejected(tmp_path: Path) -> None:
    """The roadmap's named test. An unpinned origin is refused; nothing is inferred about it."""
    _, spki, _ = ephemeral_log()
    ring = KeyRing.load(write_pins(tmp_path, [("Test Log", "https://log.test/", spki)]))

    with pytest.raises(UnknownLogKey, match="no log key is pinned"):
        ring.for_origin("https://other-log.test/")

    # A head signed by a different key is not rescued by the ring that exists: it fails, rather than
    # being matched against whichever pin happens to validate.
    other_private, other_spki, _ = ephemeral_log()
    head = sign_v1_head(other_private, 1700000000000, 10, bytes(32))
    with pytest.raises(VerificationError):
        verify_sth(head, ring, origin="https://log.test/")
    assert other_spki != ring.for_origin("https://log.test/").key_der


def test_a_production_sth_does_not_verify_under_an_unrelated_pin(
    tmp_path: Path, production_ring: KeyRing
) -> None:
    """The other direction of the same rule: a real artifact needs its own log's pin."""
    document = json.loads((FIXTURES / "production-sth.json").read_text(encoding="utf-8"))
    sth = SignedTreeHeadV1.from_v1_json(document["responses"][0])
    xenon = production_ring.for_origin("https://ct.googleapis.com/logs/eu1/xenon2026h2/")
    verify_sth(sth, production_ring, origin="https://ct.googleapis.com/logs/eu1/xenon2026h2/")

    _, foreign_spki, _ = ephemeral_log()
    foreign = KeyRing.load(write_pins(tmp_path, [("Foreign", "https://log.test/", foreign_spki)]))
    with pytest.raises(VerificationError):
        verify_sth(sth, foreign, origin="https://log.test/")
    # The Argon pin is real but is not Xenon's, and the lookup is by origin, not by "any pin that fits"
    with pytest.raises(VerificationError):
        verify_sth(sth, production_ring, origin="https://ct.googleapis.com/logs/us1/argon2026h2/")
    assert (
        xenon.log_id
        != production_ring.for_origin("https://ct.googleapis.com/logs/us1/argon2026h2/").log_id
    )


def test_a_pin_whose_id_does_not_match_its_key_is_refused(tmp_path: Path) -> None:
    """RFC 6962 section 3.2 paragraph 7: the v1 log ID is SHA-256 over the DER SPKI. Caught at load."""
    _, spki, _ = ephemeral_log()
    path = write_pins(tmp_path, [("Test Log", "https://log.test/", spki)])
    lines = path.read_text(encoding="utf-8").split("\n")
    lines[1] = 'log_id = "' + base64.b64encode(bytes(32)).decode() + '"'  # 32 bytes, wrong hash
    path.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(PinProblem, match="SHA-256 over the DER SPKI"):
        KeyRing.load(path)


def test_an_unusable_key_is_refused_at_load_not_at_verification(tmp_path: Path) -> None:
    _, spki, _ = ephemeral_log()
    tampered = spki[:-1] + bytes([spki[-1] ^ 0x01])
    path = write_pins(tmp_path, [("Test Log", "https://log.test/", tampered)])
    with pytest.raises(PinProblem, match="unusable"):
        KeyRing.load(path)


def test_a_missing_pin_file_is_a_problem_not_an_empty_ring(tmp_path: Path) -> None:
    """Silence about configuration is how a deployment ends up trusting nothing and noticing late."""
    with pytest.raises(PinProblem, match="is missing"):
        KeyRing.load(tmp_path / "nope.toml")


def test_a_duplicate_entry_is_refused(tmp_path: Path) -> None:
    _, spki, _ = ephemeral_log()
    path = write_pins(tmp_path, [("Test Log", "https://a.test/", spki)])
    path.write_text(
        path.read_text(encoding="utf-8")
        + path.read_text(encoding="utf-8").replace("https://a.test/", "https://b.test/"),
        encoding="utf-8",
    )
    with pytest.raises(PinProblem, match="duplicates"):
        KeyRing.load(path)


def test_lookup_by_log_id_refuses_an_unpinned_log(tmp_path: Path) -> None:
    _, spki, log_id = ephemeral_log()
    ring = KeyRing.load(write_pins(tmp_path, [("Test Log", "https://log.test/", spki)]))
    assert ring.by_log_id(log_id).origin == "https://log.test/"
    with pytest.raises(UnknownLogKey, match="is not pinned"):
        ring.by_log_id(bytes(32))


# v2 Log IDs for test logs only, under the X.660 "example" arc 2.999, which no real log uses. Encoded by
# asn1core rather than by hand, so the tests compare the same octets the loader produces.
TEST_LOG_OID = "2.999.9162.4"
OTHER_LOG_OID = "2.999.9162.5"


def _with_log_oid(path: Path, log_oid: str) -> Path:
    """Add a raw `log_oid = ...` line to the single entry `write_pins` wrote, after its `log_id`."""
    lines = path.read_text(encoding="utf-8").split("\n")
    if not lines[1].startswith("log_id ="):
        raise AssertionError(f"write_pins changed shape: {lines[1]!r}")
    lines.insert(2, f"log_oid = {log_oid}")
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def _pins_with_oid(directory: Path, description: str, origin: str, spki: bytes, oid: str) -> Path:
    return _with_log_oid(write_pins(directory, [(description, origin, spki)]), f'"{oid}"')


def _sign_v2_head(private: ec.EllipticCurvePrivateKey, log_id: bytes) -> SignedTreeHeadV2:
    """A v2 STH as a log serves it: a TransItem (RFC 9162 section 4.5) parsed by ctspy.

    Section 4.10 paragraph 7: the signature covers `tree_head` only, so `log_id` can be varied
    without re-signing - which is exactly why it has to be checked against the pin separately.
    """
    head = TreeHeadDataV2(timestamp=1700000000000, tree_size=1, root_hash=bytes(32))
    signature = private.sign(head.transcript(), ec.ECDSA(hashes.SHA256()))
    item = (
        Writer()
        .uint16(SIGNED_TREE_HEAD_V2)
        .opaque(log_id, length_bytes=1, minimum=2, maximum=127)
        .raw(head.transcript())
        .opaque(signature, length_bytes=2, minimum=1, maximum=65535)
        .build()
    )
    return parse_sth_transitem(item)


def test_a_v2_sth_is_matched_on_its_pinned_log_oid_never_on_the_key_hash(tmp_path: Path) -> None:
    """RFC 9162 section 4.4 and section 4.10 paragraph 4: a v2 log_id is the log's OID as DER content
    octets. The SHA-256 key_id of RFC 6962 section 3.2 paragraph 7 is the v1 identity only.
    """
    private, spki, key_hash = ephemeral_log()
    ring = KeyRing.load(
        _pins_with_oid(tmp_path, "Test Log", "https://log.test/", spki, TEST_LOG_OID)
    )
    pinned_oid = encode_oid(parse_oid_string(TEST_LOG_OID))
    assert ring.for_origin("https://log.test/").log_oid == pinned_oid

    # The conforming case: the STH names the pinned OID and is signed by the pinned key.
    pin = verify_sth(_sign_v2_head(private, pinned_oid), ring, origin="https://log.test/")
    assert pin.description == "Test Log"

    # A different OID, correctly signed by the same key, is still another log's identity.
    other_oid = encode_oid(parse_oid_string(OTHER_LOG_OID))
    with pytest.raises(VerificationError, match="names log"):
        verify_sth(_sign_v2_head(private, other_oid), ring, origin="https://log.test/")

    # The old bug: a v2 log_id equal to the 32-byte v1 key hash. Correctly signed, still refused.
    with pytest.raises(VerificationError, match="names log"):
        verify_sth(_sign_v2_head(private, key_hash), ring, origin="https://log.test/")

    # v1 is untouched by the OID: the same pin still verifies a v1 head by its key alone.
    verify_sth(sign_v1_head(private, 1700000000000, 1, bytes(32)), ring, origin="https://log.test/")


def test_a_pin_without_a_log_oid_refuses_every_v2_sth(tmp_path: Path) -> None:
    """No OID pinned means no v2 identity: refused, never inferred from the artifact (A7)."""
    private, spki, key_hash = ephemeral_log()
    ring = KeyRing.load(write_pins(tmp_path, [("Test Log", "https://log.test/", spki)]))
    assert ring.for_origin("https://log.test/").log_oid is None
    for log_id in (encode_oid(parse_oid_string(TEST_LOG_OID)), key_hash):
        with pytest.raises(VerificationError, match=r"no v2 Log ID .* is pinned for that origin"):
            verify_sth(_sign_v2_head(private, log_id), ring, origin="https://log.test/")


def test_a_v2_head_naming_another_log_is_refused(tmp_path: Path) -> None:
    """Two sources of identity must agree; reconciling them silently is the bug being prevented."""
    _, spki, _ = ephemeral_log()
    ring = KeyRing.load(
        _pins_with_oid(tmp_path, "Test Log", "https://log.test/", spki, TEST_LOG_OID)
    )
    head = TreeHeadDataV2(timestamp=1700000000000, tree_size=1, root_hash=bytes(32))
    claims_to_be_someone_else = SignedTreeHeadV2(
        log_id=encode_oid(parse_oid_string(OTHER_LOG_OID)),
        tree_head=head,
        signature=b"\x30\x06\x02\x01\x01\x02\x01\x01",
    )
    with pytest.raises(VerificationError, match="names log"):
        verify_sth(claims_to_be_someone_else, ring, origin="https://log.test/")


@pytest.mark.parametrize(
    ("log_oid", "reason"),
    [
        ('"not.an.oid"', "not a valid OID"),
        ('"3.1"', "not a valid OID"),  # first arc above 2
        ('"1.40"', "not a valid OID"),  # second arc above 39 under arc 1
        ('"1"', "not a valid OID"),  # a single arc
        ('"1.3"', "LogID<2..127>"),  # well formed, but one content octet: under the vector minimum
        # 2 octets for 2.999's folded pair (1079) + 26 arcs of 5 octets each = 132 > 127
        ('"2.999.' + ".".join(["4294967295"] * 26) + '"', "LogID<2..127>"),
        ("13", "dotted-decimal string"),  # a TOML integer, not an OID
    ],
)
def test_a_malformed_or_oversize_log_oid_is_refused_at_load(
    tmp_path: Path, log_oid: str, reason: str
) -> None:
    """RFC 9162 section 4.4 paragraphs 2 and 4: `opaque LogID<2..127>`, a DER OID's content octets."""
    _, spki, _ = ephemeral_log()
    path = _with_log_oid(write_pins(tmp_path, [("Test Log", "https://log.test/", spki)]), log_oid)
    with pytest.raises(PinProblem, match=re.escape(reason)):
        KeyRing.load(path)


def test_two_pins_sharing_a_log_oid_are_refused(tmp_path: Path) -> None:
    """Section 4.4 paragraph 1: a log's OID MUST NOT be used to identify any other log."""
    _, spki_a, _ = ephemeral_log()
    _, spki_b, _ = ephemeral_log()
    first = _pins_with_oid(tmp_path / "a", "A", "https://a.test/", spki_a, TEST_LOG_OID)
    second = _pins_with_oid(tmp_path / "b", "B", "https://b.test/", spki_b, TEST_LOG_OID)
    combined = tmp_path / "pins.toml"
    combined.write_text(
        first.read_text(encoding="utf-8") + "\n" + second.read_text(encoding="utf-8"),
        encoding="utf-8",
    )
    with pytest.raises(PinProblem, match="duplicates"):
        KeyRing.load(combined)


@pytest.mark.parametrize(
    "field",
    ["added", "source", "decided_by", "reviewed_by"],
)
def test_a_pin_nobody_can_attribute_or_revoke_is_refused(tmp_path: Path, field: str) -> None:
    _, spki, _ = ephemeral_log()
    path = write_pins(tmp_path, [("Test Log", "https://log.test/", spki)])
    text = path.read_text(encoding="utf-8")
    lines = [line for line in text.split("\n") if not line.startswith(f"{field} =")]
    path.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(PinProblem, match=field):
        KeyRing.load(path)


def _spki(
    private: rsa.RSAPrivateKey | ed25519.Ed25519PrivateKey | ec.EllipticCurvePrivateKey,
) -> bytes:
    return private.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _rsa_v1_head(private: rsa.RSAPrivateKey, *, declared: int = 1) -> SignedTreeHeadV1:
    """RFC 6962 section 3.5: a v1 STH signed with RSASSA-PKCS1-v1_5 SHA-256 over ctspy's transcript."""
    unsigned = SignedTreeHeadV1(
        timestamp=1700000000000,
        tree_size=3,
        root_hash=bytes(range(32)),
        signature=b"\x00",
        hash_algorithm=4,
        signature_algorithm=declared,
    )
    signature = private.sign(unsigned.transcript(), padding.PKCS1v15(), hashes.SHA256())
    return dataclasses.replace(unsigned, signature=signature)


def _v2_head(sign: Callable[[bytes], bytes], log_id: bytes) -> SignedTreeHeadV2:
    head = TreeHeadDataV2(timestamp=1700000000000, tree_size=1, root_hash=bytes(32))
    return SignedTreeHeadV2(log_id=log_id, tree_head=head, signature=sign(head.transcript()))


def test_an_rsa_pin_loads_and_a_short_rsa_key_is_refused(tmp_path: Path) -> None:
    """RFC 6962 section 2.1.4 paragraph 1: RSA logs use "a key of at least 2048 bits".

    A 2048-bit RSA SPKI loads, says it is RSA, keeps the v1 log_id = SHA-256(DER SPKI) check (RFC 6962 section 3.2
    paragraph 7) and the optional v2 `log_oid`; a 1024-bit one is refused on load, not at verification.
    """
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    spki = _spki(private)
    ring = KeyRing.load(
        _pins_with_oid(tmp_path, "RSA Log", "https://rsa.test/", spki, TEST_LOG_OID)
    )
    pin = ring.for_origin("https://rsa.test/")
    assert pin.key_type == RSA
    assert pin.log_id == hashlib.sha256(spki).digest()
    assert pin.log_oid == encode_oid(parse_oid_string(TEST_LOG_OID))
    assert ring.by_log_id(pin.log_id) is pin
    with pytest.raises(VerificationError, match="not P-256"):
        pin.key()

    wrong_id = write_pins(tmp_path / "id", [("RSA Log", "https://rsa.test/", spki)])
    lines = wrong_id.read_text(encoding="utf-8").split("\n")
    lines[1] = 'log_id = "' + base64.b64encode(bytes(32)).decode() + '"'
    wrong_id.write_text("\n".join(lines), encoding="utf-8")
    with pytest.raises(PinProblem, match="SHA-256 over the DER SPKI"):
        KeyRing.load(wrong_id)

    short_bits = 1024  # under RFC 6962 section 2.1.4 paragraph 1's minimum, on purpose
    short = _spki(rsa.generate_private_key(public_exponent=65537, key_size=short_bits))
    with pytest.raises(PinProblem, match=r"1024 bits.*at least 2048"):
        KeyRing.load(write_pins(tmp_path / "short", [("Short", "https://short.test/", short)]))

    p384 = _spki(ec.generate_private_key(ec.SECP384R1()))
    with pytest.raises(PinProblem, match="unusable"):
        KeyRing.load(write_pins(tmp_path / "p384", [("P-384", "https://p384.test/", p384)]))
    _, p256, _ = ephemeral_log()
    ecdsa_ring = KeyRing.load(
        write_pins(tmp_path / "p256", [("P-256", "https://p256.test/", p256)])
    )
    assert ecdsa_ring.for_origin("https://p256.test/").key_type == ECDSA_P256


def test_an_rsa_pin_verifies_a_v1_sth_and_refuses_everything_else(tmp_path: Path) -> None:
    """RFC 6962 section 3.5 (the TreeHeadSignature ctspy builds) signed per section 2.1.4 paragraph 1 with RSA.

    A genuine RSA v1 STH verifies; one by another RSA key fails; one declaring ecdsa(3) under the RSA pin fails;
    a v2 STH under the RSA pin is refused, because RFC 9162 section 10.2.2 (Table 11) registers no RSA scheme.
    """
    private = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    origin = "https://rsa.test/"
    ring = KeyRing.load(_pins_with_oid(tmp_path, "RSA Log", origin, _spki(private), TEST_LOG_OID))
    assert verify_sth(_rsa_v1_head(private), ring, origin=origin).description == "RSA Log"

    forger = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(VerificationError, match="does not verify"):
        verify_sth(_rsa_v1_head(forger), ring, origin=origin)
    with pytest.raises(VerificationError, match=r"only sha256\(4\)/rsa\(1\)"):
        verify_sth(_rsa_v1_head(private, declared=3), ring, origin=origin)

    oid = encode_oid(parse_oid_string(TEST_LOG_OID))
    v2 = _v2_head(lambda data: private.sign(data, padding.PKCS1v15(), hashes.SHA256()), oid)
    with pytest.raises(VerificationError, match=re.escape("10.2.2")):
        verify_sth(v2, ring, origin=origin)


def test_an_ed25519_pin_verifies_a_v2_sth_and_refuses_a_v1_one(tmp_path: Path) -> None:
    """RFC 9162 section 2.2 paragraph 1 and section 10.2.2 paragraph 7 (Table 11): ed25519 is a v2 algorithm.

    The signature covers `tree_head` (section 4.10 paragraph 7). RFC 6962 section 2.1.4 paragraph 1 allows a v1
    log only P-256 or RSA, so a v1 STH under an Ed25519 pin is refused, whoever signed it.
    """
    private = ed25519.Ed25519PrivateKey.generate()
    origin = "https://ed.test/"
    ring = KeyRing.load(_pins_with_oid(tmp_path, "Ed Log", origin, _spki(private), TEST_LOG_OID))
    assert ring.for_origin(origin).key_type == ED25519
    oid = encode_oid(parse_oid_string(TEST_LOG_OID))
    assert verify_sth(_v2_head(private.sign, oid), ring, origin=origin).description == "Ed Log"

    other = ed25519.Ed25519PrivateKey.generate()
    with pytest.raises(VerificationError, match="does not verify"):
        verify_sth(_v2_head(other.sign, oid), ring, origin=origin)
    with pytest.raises(VerificationError, match="names log"):
        verify_sth(
            _v2_head(private.sign, hashlib.sha256(_spki(private)).digest()), ring, origin=origin
        )
    v1 = SignedTreeHeadV1(
        timestamp=1700000000000, tree_size=1, root_hash=bytes(32), signature=b"\x00"
    )
    v1 = dataclasses.replace(v1, signature=private.sign(v1.transcript()))
    with pytest.raises(VerificationError, match=re.escape("2.1.4")):
        verify_sth(v1, ring, origin=origin)
