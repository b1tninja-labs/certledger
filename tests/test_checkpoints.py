"""Our own checkpoints and the mirror diff (`cl.self-transparency`, trust model I9).

Offline: the key is a throwaway Ed25519 key, the mirror is a second store or a callable, and nothing is
served. Every test feeds the comparison something an edited history would produce.
"""

from __future__ import annotations

import hashlib

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from ctspy import merkle

from certledger.checkpoints import (
    CheckpointRefused,
    MirrorVerdict,
    OwnCheckpointStore,
    OwnLog,
    Signer,
    compare_with_mirror,
    signer_verifier,
)
from certledger.heads import (
    BadConsistencyProof,
    HeadDivergence,
    MissingConsistencyProof,
    TreeShrank,
)

ORIGIN = "certledger.test/self"
NAME = "certledger.test-self"


def make_signer(name: str = NAME) -> Signer:
    key = Ed25519PrivateKey.generate()
    return Signer(name, key.public_key().public_bytes_raw(), key.sign)


SIGNER = make_signer()
VERIFIER = signer_verifier(SIGNER)


def filled(count: int, *, origin: str = ORIGIN, tag: bytes = b"") -> OwnLog:
    log = OwnLog(origin)
    for index in range(count):
        log.append("anomaly", tag + b"finding %d" % index)
    return log


def test_leaves_are_rfc9162_leaf_hashes_of_kind_and_body() -> None:
    log = OwnLog(ORIGIN)
    log.append("artifact", b"a")
    log.append("absence", b"b")
    assert log.leaf(1) == b"absence\nb"
    assert log.root() == merkle.tree_hash([b"artifact\na", b"absence\nb"])
    index = log.append("anomaly", b"c")
    path = log.inclusion_proof(index)
    assert merkle.verify_inclusion(merkle.leaf_hash(log.leaf(index)), index, 3, path, log.root())
    with pytest.raises(ValueError, match="publishes"):
        log.append("observation", b"x")
    assert OwnLog(ORIGIN).root() == hashlib.sha256(b"").digest()


def test_our_checkpoint_is_mirrored() -> None:
    log = filled(5)
    ours = log.checkpoint(SIGNER)
    mirror = OwnCheckpointStore(ORIGIN, VERIFIER)
    mirror.accept(ours)
    comparison = compare_with_mirror(ours, mirror, VERIFIER)
    assert comparison.verdict is MirrorVerdict.AGREE
    assert not comparison.alarming
    assert comparison.ours == ours
    assert comparison.mirror == ours
    # A mirror may equally be a callable the caller owns.
    assert compare_with_mirror(ours, lambda: ours, VERIFIER).verdict is MirrorVerdict.AGREE
    # The mirror diff is one function with six outcomes; the gate is that every one of them is reached.
    test_a_locally_tampered_checkpoint_is_caught_by_the_mirror()
    test_a_lagging_mirror_is_not_an_alarm()
    test_a_mirror_ahead_of_our_record_means_we_were_rolled_back()
    test_an_empty_tree_is_a_prefix_of_anything()
    test_a_signed_checkpoint_with_a_wrong_key_is_refused()
    test_a_checkpoint_for_another_origin_is_refused()
    test_an_empty_store_cannot_be_a_mirror()


def test_a_locally_tampered_checkpoint_is_caught_by_the_mirror() -> None:
    honest = filled(6)
    published = honest.checkpoint(SIGNER)
    # Someone with the key and the host rewrites item 2 and re-signs a tree of the same size.
    edited = filled(6)
    edited._leaves[2] = b"anomaly\nnothing to see"
    tampered = edited.checkpoint(SIGNER)
    assert tampered != published

    comparison = compare_with_mirror(tampered, published, VERIFIER)
    assert comparison.verdict is MirrorVerdict.SPLIT_VIEW
    assert comparison.alarming
    assert comparison.ours == tampered
    assert comparison.mirror == published

    # An edit that is hidden behind growth is caught by the failing consistency proof.
    edited.append("anomaly", b"later")
    grown = edited.checkpoint(SIGNER)
    comparison = compare_with_mirror(
        grown,
        published,
        VERIFIER,
        proof=lambda first, second: edited.consistency_proof(first, second),
    )
    assert comparison.verdict is MirrorVerdict.SPLIT_VIEW
    assert comparison.mirror == published


def test_a_lagging_mirror_is_not_an_alarm() -> None:
    log = filled(3)
    old = log.checkpoint(SIGNER)
    for index in range(4):
        log.append("artifact", b"more %d" % index)
    new = log.checkpoint(SIGNER)
    comparison = compare_with_mirror(
        new, old, VERIFIER, proof=lambda first, second: log.consistency_proof(first, second)
    )
    assert comparison.verdict is MirrorVerdict.MIRROR_LAGS
    assert not comparison.alarming
    # Without a proof the lag is not claimed, and not alarmed either.
    unproven = compare_with_mirror(new, old, VERIFIER)
    assert unproven.verdict is MirrorVerdict.UNPROVEN
    assert not unproven.alarming


def test_a_mirror_ahead_of_our_record_means_we_were_rolled_back() -> None:
    log = filled(2)
    ours = log.checkpoint(SIGNER)
    log.append("absence", b"x")
    log.append("absence", b"y")
    mirror = log.checkpoint(SIGNER)
    comparison = compare_with_mirror(
        ours, mirror, VERIFIER, proof=lambda first, second: log.consistency_proof(first, second)
    )
    assert comparison.verdict is MirrorVerdict.OURS_BEHIND
    assert comparison.alarming
    # And a rollback onto a different history is a split view.
    other = filled(2, tag=b"other ")
    split = compare_with_mirror(
        other.checkpoint(SIGNER),
        mirror,
        VERIFIER,
        proof=lambda first, second: log.consistency_proof(first, second),
    )
    assert split.verdict is MirrorVerdict.SPLIT_VIEW


def test_an_empty_tree_is_a_prefix_of_anything() -> None:
    empty = OwnLog(ORIGIN).checkpoint(SIGNER)
    full = filled(2).checkpoint(SIGNER)
    assert compare_with_mirror(full, empty, VERIFIER).verdict is MirrorVerdict.MIRROR_LAGS


def test_a_signed_checkpoint_with_a_wrong_key_is_refused() -> None:
    stranger = make_signer()
    forged = filled(3).checkpoint(stranger)
    store = OwnCheckpointStore(ORIGIN, VERIFIER)
    with pytest.raises(CheckpointRefused):
        store.accept(forged)
    assert store.current() is None
    # A forged mirror copy is a finding, not an exception, and is kept.
    ours = filled(3).checkpoint(SIGNER)
    comparison = compare_with_mirror(ours, forged, VERIFIER)
    assert comparison.verdict is MirrorVerdict.MIRROR_UNVERIFIED
    assert comparison.alarming
    assert comparison.mirror == forged
    # Our own checkpoint under the wrong key raises.
    with pytest.raises(CheckpointRefused):
        compare_with_mirror(forged, ours, VERIFIER)
    # Same name, same key id is impossible to fake; a bit-flipped signature is refused too.
    flipped = bytearray(ours)
    flipped[-6] ^= 0x01
    with pytest.raises(CheckpointRefused):
        OwnCheckpointStore(ORIGIN, VERIFIER).accept(bytes(flipped))


def test_a_checkpoint_for_another_origin_is_refused() -> None:
    store = OwnCheckpointStore(ORIGIN, VERIFIER)
    with pytest.raises(CheckpointRefused):
        store.accept(filled(1, origin="other.test/log").checkpoint(SIGNER))
    ours = filled(1).checkpoint(SIGNER)
    other = filled(1, origin="other.test/log").checkpoint(SIGNER)
    assert compare_with_mirror(ours, other, VERIFIER).verdict is MirrorVerdict.MIRROR_UNVERIFIED


def test_the_store_is_monotonic_and_growth_needs_a_proof() -> None:
    log = filled(3)
    store = OwnCheckpointStore(ORIGIN, VERIFIER)
    first = store.accept(log.checkpoint(SIGNER))
    assert first.bootstrap
    small = log.checkpoint(SIGNER)
    for index in range(3):
        log.append("artifact", b"g%d" % index)
    big = log.checkpoint(SIGNER)

    with pytest.raises(MissingConsistencyProof):
        store.accept(big)
    with pytest.raises(BadConsistencyProof):
        store.accept(big, consistency=(b"\x00" * 32,))
    grown = store.accept(big, consistency=log.consistency_proof(3))
    assert not grown.bootstrap
    assert grown.tree_size == 6
    assert grown.signed == big

    with pytest.raises(TreeShrank):
        store.accept(small)
    assert store.current() == grown
    assert len(store.history()) == 2

    edited = filled(6)
    edited._leaves[0] = b"anomaly\nedited"
    with pytest.raises(HeadDivergence):
        store.accept(edited.checkpoint(SIGNER))
    # The same checkpoint offered again is accepted without a proof.
    store.accept(big)
    current = store.current()
    assert current is not None
    assert current.tree_size == 6


def test_growth_from_an_empty_checkpoint_needs_no_proof() -> None:
    store = OwnCheckpointStore(ORIGIN, VERIFIER)
    store.accept(OwnLog(ORIGIN).checkpoint(SIGNER))
    assert store.accept(filled(2).checkpoint(SIGNER)).tree_size == 2


def test_an_empty_store_cannot_be_a_mirror() -> None:
    with pytest.raises(CheckpointRefused):
        compare_with_mirror(
            filled(1).checkpoint(SIGNER), OwnCheckpointStore(ORIGIN, VERIFIER), VERIFIER
        )
