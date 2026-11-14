"""`cl.sth-timestamps`: the timestamp promises of RFC 9162 section 4.10 paragraphs 1 and 5.

The leaves are synthetic v1 `MerkleTreeLeaf` octets built with ctspy's own structures, so each carries a chosen
SCT timestamp (RFC 6962 section 3.4 paragraph 8: the leaf's timestamp is the SCT's). Heads are signed by a
throwaway key and go through `HeadStore.accept` with real consistency proofs, so every head audited here is
one the store would have accepted - which is the point: none of these violations is caught at acceptance.
"""

from __future__ import annotations

import datetime
from pathlib import Path

import pytest
from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from ctspy import entry as ctentry
from ctspy import merkle

from certledger import EntryRecord, EntryStore, HeadStore, KeyRing
from certledger.logparams import LogParameters, Verdict
from certledger.sthaudit import (
    TimestampRule,
    audit_freshness,
    audit_leaves,
    audit_progression,
    leaf_timestamp,
)

ORIGIN = "https://log.test"
T0 = 1_700_000_000_000


class Log:
    def __init__(self, tmp_path: Path) -> None:
        self.private, spki, self.log_id = ephemeral_log()
        self.ring = KeyRing.load(write_pins(tmp_path, [("Test Log", ORIGIN, spki)]))
        self.heads = HeadStore()
        self.entries = EntryStore()
        self.leaves: list[bytes] = []

    def add_leaves(self, *stamps: int) -> None:
        for stamp in stamps:
            leaf = ctentry.MerkleTreeLeaf(
                raw=b"",
                version=0,
                leaf_type=0,
                entry=ctentry.TimestampedEntry(
                    timestamp=stamp,
                    entry=ctentry.X509Entry(certificate=f"cert {len(self.leaves)}".encode()),
                    extensions=b"",
                ),
            ).transcript()
            self.entries.add(
                EntryRecord.from_bytes(
                    log_id=self.log_id,
                    index=len(self.leaves),
                    leaf_input=leaf,
                    extra_data=b"\x00\x00\x00",
                    receipt=a_receipt("p-entries"),
                )
            )
            self.leaves.append(leaf)

    def sign(self, size: int, timestamp: int, path_id: str = "p-test") -> None:
        history = self.heads.history(self.log_id)
        previous = history[-1] if history else None
        proof = None
        if previous is not None and previous.tree_size < size:
            proof = merkle.consistency_path(previous.tree_size, self.leaves[:size])
        self.heads.accept(
            sign_v1_head(self.private, timestamp, size, merkle.tree_hash(self.leaves[:size])),
            self.ring,
            origin=ORIGIN,
            receipt=a_receipt(path_id),
            consistency=proof,
        )


@pytest.fixture
def log(tmp_path: Path) -> Log:
    return Log(tmp_path)


def test_a_head_older_than_its_newest_leaf_is_a_finding(log: Log) -> None:
    """RFC9162§4.10¶5: the head's timestamp MUST be at least as recent as the newest SCT in its tree."""
    log.add_leaves(T0, T0 + 5_000, T0 + 2_000)
    log.sign(3, T0 + 4_000)

    audit = audit_leaves(log.heads.history(log.log_id), log.entries)
    assert audit.verdict is Verdict.VIOLATED
    (finding,) = audit.findings
    assert finding.rule is TimestampRule.OLDER_THAN_LEAF
    assert finding.leaf_index == 1
    assert finding.leaf_timestamp == T0 + 5_000
    assert finding.heads[0].receipt.path_id == "p-test", "the finding keeps the head's receipt"


def test_a_head_at_least_as_recent_as_its_leaves_holds(log: Log) -> None:
    log.add_leaves(T0, T0 + 5_000)
    log.sign(2, T0 + 5_000)
    assert audit_leaves(log.heads.history(log.log_id), log.entries).verdict is Verdict.HOLDS


def test_a_head_whose_leaves_are_not_all_held_is_unknown(log: Log) -> None:
    """A leaf only testifies about a tree whose root it is proven to hash into."""
    log.add_leaves(T0, T0 + 9_000)
    log.leaves.append(b"never stored")
    log.sign(3, T0 + 1)
    audit = audit_leaves(log.heads.history(log.log_id), log.entries)
    assert audit.verdict is Verdict.UNKNOWN
    assert "not held" in audit.unknown[0]
    assert leaf_timestamp(b"never stored") is None


def test_a_larger_tree_whose_timestamp_did_not_advance_is_a_finding(log: Log) -> None:
    """RFC9162§4.10¶5: each subsequent timestamp MUST be more recent than the previous update's."""
    log.add_leaves(T0, T0 + 1)
    log.sign(1, T0 + 1_000)
    log.sign(2, T0 + 1_000)
    audit = audit_progression(log.heads.history(log.log_id))
    assert audit.verdict is Verdict.VIOLATED
    (finding,) = audit.findings
    assert finding.rule is TimestampRule.DID_NOT_ADVANCE
    assert [head.tree_size for head in finding.heads] == [1, 2]


def test_a_re_signed_tree_seen_out_of_order_is_not_a_finding(log: Log) -> None:
    """Front ends may lag (RFC9162§5¶4), so the observation order of two signings of one tree proves nothing."""
    log.add_leaves(T0)
    log.sign(1, T0 + 2_000)
    log.sign(1, T0 + 1_000)
    log.sign(1, T0 + 2_000)
    assert audit_progression(log.heads.history(log.log_id)).verdict is Verdict.HOLDS


def test_the_latest_head_older_than_the_mmd_is_a_finding(log: Log) -> None:
    """RFC9162§4.10¶1: the latest STH returned MUST be no older than the MMD."""
    log.add_leaves(T0)
    log.sign(1, T0)
    head = log.heads.current(log.log_id)
    params = LogParameters(origin=ORIGIN, log_id=log.log_id, mmd=datetime.timedelta(hours=24))
    signed = datetime.datetime.fromtimestamp(T0 / 1000, datetime.UTC)

    fresh = audit_freshness(head, params, now=signed + datetime.timedelta(hours=23))
    assert fresh.verdict is Verdict.HOLDS
    stale = audit_freshness(head, params, now=signed + datetime.timedelta(hours=25))
    assert stale.verdict is Verdict.VIOLATED
    assert stale.findings[0].rule is TimestampRule.OLDER_THAN_MMD
    # Without an injected moment the receipt's fetch time is used; T0 is years before this receipt.
    assert audit_freshness(head, params).verdict is Verdict.VIOLATED
