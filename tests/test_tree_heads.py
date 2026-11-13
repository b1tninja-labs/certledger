"""Monotonic tree heads, consistency on growth, and inclusion against an accepted head.

Phase 1's exit test is the negative one: *injected fixtures for a stale tree, a bad proof and a wrong
key must all be rejected.* Every test here feeds the store something a log could plausibly send and
checks whether believing it would have been wrong.

The heads are signed by throwaway keys (`_support.ephemeral_log`) rather than by a production log,
because a monotonicity test needs two heads of one tree lineage and no log publishes those on demand.
The signature path is pinned against real artifacts in `test_key_pins.py` and in ctspy's own suite, so
what is under test here is the ordering and proof rules, not the arithmetic.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import pytest
from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from cryptography.hazmat.primitives.asymmetric import ec
from ctspy import merkle
from ctspy.errors import VerificationError
from ctspy.sth import SignedTreeHeadV1

from certledger.heads import (
    BadConsistencyProof,
    HeadDivergence,
    HeadRecord,
    HeadStore,
    MissingConsistencyProof,
    TreeShrank,
    UnacceptedHead,
    UnknownHead,
)
from certledger.keys import KeyRing

ORIGIN = "https://log.test/"
LogFixture = tuple[ec.EllipticCurvePrivateKey, KeyRing, bytes]


@pytest.fixture
def log(tmp_path: Path) -> LogFixture:
    private, spki, log_id = ephemeral_log()
    ring = KeyRing.load(write_pins(tmp_path, [("Test Log", ORIGIN, spki)]))
    return private, ring, log_id


def entries(count: int) -> list[bytes]:
    return [f"leaf {index}".encode() for index in range(count)]


def head(private: ec.EllipticCurvePrivateKey, tree: list[bytes], size: int) -> SignedTreeHeadV1:
    return sign_v1_head(private, 1700000000000 + size, size, merkle.tree_hash(tree[:size]))


def test_sth_signature_round_trip(log: LogFixture) -> None:
    """The roadmap's named test for `cl.sth-verify`: sign, parse, verify, and reject a forgery."""
    private, ring, log_id = log
    tree = entries(5)
    store = HeadStore()
    record = store.accept(head(private, tree, 5), ring, origin=ORIGIN, receipt=a_receipt())
    assert record.tree_size == 5
    assert record.root_hash == merkle.tree_hash(tree)
    assert record.log_id == log_id
    assert record.bootstrap is True, "a first head is a baseline, not a proven history"

    again = store.accept(head(private, tree, 5), ring, origin=ORIGIN, receipt=a_receipt("p-again"))
    assert again.tree_size == 5
    assert len(store.history(log_id)) == 2, "staleness is recorded, not swallowed"

    forged = SignedTreeHeadV1(
        timestamp=1700000000005,
        tree_size=6,
        root_hash=merkle.tree_hash(entries(6)),
        signature=head(private, tree, 5).signature,
    )
    with pytest.raises(VerificationError, match="does not verify"):
        store.accept(forged, ring, origin=ORIGIN, receipt=a_receipt("p-forged"))


def test_smaller_tree_is_rejected(log: LogFixture) -> None:
    """A decrease is an incident, not a data error (I4): raised, never clamped or retried."""
    private, ring, log_id = log
    tree = entries(9)
    store = HeadStore()
    store.accept(head(private, tree, 9), ring, origin=ORIGIN, receipt=a_receipt())
    with pytest.raises(TreeShrank, match="went backwards"):
        store.accept(head(private, tree, 8), ring, origin=ORIGIN, receipt=a_receipt("p-8"))
    assert store.current(log_id).tree_size == 9, "the store must not move backwards"

    diverging = sign_v1_head(private, 1700000000009, 9, hashlib.sha256(b"other history").digest())
    with pytest.raises(HeadDivergence, match="two roots"):
        store.accept(diverging, ring, origin=ORIGIN, receipt=a_receipt("p-div"))
    assert store.current(log_id).root_hash == merkle.tree_hash(tree)


def test_mstc_rejects_bad_proof(log: LogFixture) -> None:
    """Growth is only believed with a consistency proof that verifies (RFC 9162 section 2.1.4)."""
    private, ring, log_id = log
    tree = entries(9)
    store = HeadStore()
    store.accept(head(private, tree, 5), ring, origin=ORIGIN, receipt=a_receipt("p-5"))

    with pytest.raises(MissingConsistencyProof, match="needs a consistency proof"):
        store.accept(head(private, tree, 9), ring, origin=ORIGIN, receipt=a_receipt("p-none"))

    honest = merkle.consistency_path(5, tree)
    unrelated = merkle.tree_hash(entries(7))
    with pytest.raises(BadConsistencyProof, match="does not verify"):
        store.accept(
            head(private, tree, 9),
            ring,
            origin=ORIGIN,
            receipt=a_receipt("p-bad"),
            consistency=(*honest[:-1], unrelated),
        )
    assert store.current(log_id).tree_size == 5, "a rejected growth leaves the head where it was"

    accepted = store.accept(
        head(private, tree, 9),
        ring,
        origin=ORIGIN,
        receipt=a_receipt("p-good"),
        consistency=honest,
    )
    assert accepted.tree_size == 9
    assert accepted.bootstrap is False


def test_mth_and_audit_path(log: LogFixture) -> None:
    """MTH is the tree hash; an audit path proves a leaf against a head this store accepted."""
    private, ring, log_id = log
    tree = entries(9)
    store = HeadStore()
    store.accept(head(private, tree, 9), ring, origin=ORIGIN, receipt=a_receipt("p-9"))

    leaf = merkle.leaf_hash(tree[3])
    assert leaf == hashlib.sha256(b"\x00" + tree[3]).digest(), "a leaf hash is 0x00 || MTL"
    assert store.verify_inclusion(log_id, leaf, 3, merkle.inclusion_path(3, tree)) is True

    assert (
        store.verify_inclusion(
            log_id, merkle.leaf_hash(b"never logged"), 3, merkle.inclusion_path(3, tree)
        )
        is False
    )
    with pytest.raises(UnacceptedHead, match="unaccepted root"):
        store.verify_inclusion(log_id, leaf, 3, merkle.inclusion_path(3, tree), tree_size=7)
    with pytest.raises(UnknownHead, match="beyond the head"):
        store.verify_inclusion(log_id, leaf, 3, (), tree_size=10)
    with pytest.raises(UnknownHead, match="no head accepted"):
        store.verify_inclusion(bytes(32), leaf, 3, ())


def test_every_object_has_a_receipt(log: LogFixture) -> None:
    """Nothing leaves the verification layer without provenance (I6), and the type enforces it."""
    private, ring, _ = log
    tree = entries(4)
    store = HeadStore()
    record = store.accept(head(private, tree, 4), ring, origin=ORIGIN, receipt=a_receipt("p-4"))
    assert record.receipt.path_id == "p-4"
    assert record.receipt.peer_address == "127.0.0.1"
    assert "p-4" in record.summary()

    with pytest.raises(TypeError):
        HeadRecord(  # type: ignore[call-arg]
            log_id=bytes(32),
            tree_size=1,
            root_hash=bytes(32),
            timestamp=0,
            accepted_utc="2026-11-05T00:00:00+00:00",
            bootstrap=False,
        )


def _walk_inclusion(
    index: int, size: int, path: tuple[bytes, ...], leaf: bytes, *, stop_at_zero: bool
) -> tuple[bytes | None, int]:
    """RFC 9162 section 2.1.3.2 steps 2-5 with step 4.b.ii written both ways.

    `stop_at_zero=True` is the printed text, "until either LSB(fn) is set or fn is 0"; False is the held
    erratum 8670's reading, "until LSB(fn) is set". Returns the computed root, or None when the walk
    refused (a path too short or too long), and how many times the shift loop ran with `fn == 0`.
    """
    fn, sn = index, size - 1
    acc = leaf
    zero_exits = 0
    for node in path:
        if sn == 0:
            return None, zero_exits
        if fn & 1 or fn == sn:
            acc = merkle.node_hash(node, acc)
            if not fn & 1:
                while not fn & 1:
                    if stop_at_zero and fn == 0:
                        zero_exits += 1
                        break
                    fn >>= 1
                    sn >>= 1
        else:
            acc = merkle.node_hash(acc, node)
        fn >>= 1
        sn >>= 1
    return (acc if sn == 0 else None), zero_exits


def test_inclusion_even_case_terminates_with_fn_odd(log: LogFixture) -> None:
    """Erratum 8670 (held, RFC 9162 section 2.1.3.2 step 4.b.ii): every size 1-130, every index.

    Three claims, each over the whole small-tree space and against `ctspy.merkle` as the reference
    implementation. (1) `HeadStore.verify_inclusion` accepts every path ctspy generates and the root it
    reaches is the head's. (2) The "or fn is 0" clause of the printed text is unreachable: no walk over a
    generated path ever leaves the shift loop through `fn == 0`, so the two readings compute the same root
    on all of them. (3) The even case `fn == sn` with `fn > 0` is exercised (60 or more times), and the
    corrected loop, which has no `fn == 0` exit and would spin forever on it, terminates on every one, so
    it ends with `fn` odd: the erratum's point, and why deleting the clause changes nothing. The erratum is held, not
    verified: this tests the behaviour, not the corrected wording.
    """
    private, ring, log_id = log
    tree = entries(130)
    even_cases = 0
    for size in range(1, 131):
        store = HeadStore()
        store.accept(head(private, tree, size), ring, origin=ORIGIN, receipt=a_receipt(f"p-{size}"))
        root = merkle.tree_hash(tree[:size])
        for index in range(size):
            path = tuple(merkle.inclusion_path(index, tree[:size]))
            leaf = merkle.leaf_hash(tree[index])
            assert store.verify_inclusion(log_id, leaf, index, path) is True, (size, index)
            printed, zero_exits = _walk_inclusion(index, size, path, leaf, stop_at_zero=True)
            corrected, _ = _walk_inclusion(index, size, path, leaf, stop_at_zero=False)
            assert printed == corrected == root, (size, index)
            assert zero_exits == 0, (
                f"fn reached 0 inside the shift loop at size {size} index {index}"
            )
            if index == size - 1 and index > 0 and index % 2 == 0:
                even_cases += 1  # fn == sn with fn even and positive: the case the erratum is about
    assert even_cases >= 60, "the even case must actually be exercised"


def test_inclusion_refuses_a_path_of_the_wrong_length_or_for_another_index(log: LogFixture) -> None:
    """The refusals that make the loop's exit condition matter: short, long and misplaced paths."""
    private, ring, log_id = log
    tree = entries(130)
    for size in (1, 2, 3, 7, 8, 9, 64, 65, 129, 130):
        store = HeadStore()
        store.accept(head(private, tree, size), ring, origin=ORIGIN, receipt=a_receipt(f"w-{size}"))
        for index in range(size):
            path = tuple(merkle.inclusion_path(index, tree[:size]))
            leaf = merkle.leaf_hash(tree[index])
            if path:
                assert store.verify_inclusion(log_id, leaf, index, path[:-1]) is False
            assert store.verify_inclusion(log_id, leaf, index, (*path, bytes(32))) is False
            other = (index + 1) % size
            if other != index:
                assert store.verify_inclusion(log_id, leaf, other, path) is False, (size, index)
