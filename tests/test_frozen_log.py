"""`cl.final-sth`: a frozen log's Final STH is the walk's target, and a head that differs from it is misbehaviour.

RFC 9162 section 4.1 paragraph 2 (the Final STH parameter, so that "no new entries can be added without
detection"), section 4.13 paragraph 2 (issue a final STH and publish it as a parameter) and section 9 paragraph
4 (an algorithm deprecation freezes the log). Every head below goes through `HeadStore.accept` with a verified
consistency proof - the store has no idea the log was frozen, which is why this audit exists.
"""

from __future__ import annotations

from pathlib import Path

import pytest
from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from cryptography.hazmat.primitives.asymmetric import ec
from ctspy import merkle

from certledger import HeadStore, KeyRing
from certledger.frozen import audit_frozen, walk_target
from certledger.logparams import LogParameters, Verdict

ORIGIN = "https://log.test"
T0 = 1_700_000_000_000
LEAVES = [f"leaf {index}".encode() for index in range(8)]


class Frozen:
    def __init__(self, tmp_path: Path) -> None:
        self.private, spki, self.log_id = ephemeral_log()
        self.ring = KeyRing.load(write_pins(tmp_path, [("Test Log", ORIGIN, spki)]))
        self.store = HeadStore()
        self.final = sign_v1_head(self.private, T0, 4, merkle.tree_hash(LEAVES[:4]))
        self.params = LogParameters(origin=ORIGIN, log_id=self.log_id).with_final_sth(
            self.final, self.ring
        )

    def accept(self, private: ec.EllipticCurvePrivateKey, size: int, timestamp: int) -> None:
        history = self.store.history(self.log_id)
        proof = None
        if history and history[-1].tree_size < size:
            proof = merkle.consistency_path(history[-1].tree_size, LEAVES[:size])
        self.store.accept(
            sign_v1_head(private, timestamp, size, merkle.tree_hash(LEAVES[:size])),
            self.ring,
            origin=ORIGIN,
            receipt=a_receipt(f"p-{size}-{timestamp}"),
            consistency=proof,
        )


@pytest.fixture
def frozen(tmp_path: Path) -> Frozen:
    return Frozen(tmp_path)


def test_a_head_beyond_the_final_sth_is_misbehaviour(frozen: Frozen) -> None:
    """RFC9162§4.13¶2: after the Final STH, a larger tree is entries added after the log promised none."""
    frozen.accept(frozen.private, 4, T0)
    frozen.accept(frozen.private, 6, T0 + 1_000)

    target = walk_target(frozen.store.history(frozen.log_id), frozen.params)
    assert target.head is not None
    assert target.head.tree_size == 4, "the walk stops at the Final STH, not at the newer head"

    audit = audit_frozen(frozen.store.history(frozen.log_id), frozen.params)
    assert audit.verdict is Verdict.VIOLATED
    (finding,) = audit.findings
    assert finding.head.tree_size == 6
    assert finding.head.receipt.path_id == "p-6-1700000001000"
    assert "beyond the Final STH" in finding.detail


def test_re_signing_the_final_tree_is_not_a_finding(frozen: Frozen) -> None:
    """RFC9162§4.10¶1: a log that accepts nothing MUST sign the same root with a fresh timestamp."""
    frozen.accept(frozen.private, 2, T0 - 5_000)
    frozen.accept(frozen.private, 4, T0)
    frozen.accept(frozen.private, 4, T0 + 86_400_000)
    assert audit_frozen(frozen.store.history(frozen.log_id), frozen.params).verdict is Verdict.HOLDS


def test_a_smaller_tree_signed_after_the_final_sth_is_misbehaviour(frozen: Frozen) -> None:
    frozen.accept(frozen.private, 2, T0 + 1)
    frozen.accept(frozen.private, 4, T0)
    audit = audit_frozen(frozen.store.history(frozen.log_id), frozen.params)
    assert audit.verdict is Verdict.VIOLATED
    assert audit.findings[0].head.tree_size == 2


def test_a_final_sth_never_accepted_is_no_target(frozen: Frozen) -> None:
    frozen.accept(frozen.private, 2, T0 - 1)
    target = walk_target(frozen.store.history(frozen.log_id), frozen.params)
    assert target.head is None
    assert "HeadStore.accept" in target.reason


def test_an_unrecorded_log_is_neither_frozen_nor_open(frozen: Frozen) -> None:
    frozen.accept(frozen.private, 6, T0)
    params = LogParameters(origin=ORIGIN, log_id=frozen.log_id)
    assert audit_frozen(frozen.store.history(frozen.log_id), params).verdict is Verdict.UNKNOWN
    target = walk_target(frozen.store.history(frozen.log_id), params)
    assert target.head is not None
    assert target.frozen is None
