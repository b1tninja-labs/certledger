"""`cl.sth-frequency`: more STHs in one MMD than the log declared is signed proof of misbehaviour.

RFC 9162 section 4.10 paragraph 1 (MUST NOT produce STHs more frequently than declared), section 4.1 paragraph
2 (the count is per "any period equal to the Maximum Merge Delay"), section 8.3 paragraph 3 (an audited
property) and section 11.3 paragraph 3 (the proof is "a series of STHs that were issued too closely together").
Every head here is a re-signing of one tree - the per-client marking the paragraph forbids does not need the
tree to change, so a fresh timestamp is a new STH.
"""

from __future__ import annotations

import datetime
from pathlib import Path

import pytest
from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from ctspy import merkle

from certledger import HeadStore, KeyRing
from certledger.frequency import audit_frequency
from certledger.logparams import LogParameters, Verdict

ORIGIN = "https://log.test"
T0 = 1_700_000_000_000
MINUTE = 60_000
ROOT = merkle.tree_hash([b"a"])


def heads_at(tmp_path: Path, *stamps: int) -> tuple[HeadStore, LogParameters]:
    private, spki, log_id = ephemeral_log()
    ring = KeyRing.load(write_pins(tmp_path, [("Test Log", ORIGIN, spki)]))
    store = HeadStore()
    for number, stamp in enumerate(stamps):
        store.accept(
            sign_v1_head(private, stamp, 1, ROOT),
            ring,
            origin=ORIGIN,
            receipt=a_receipt(f"p-{number}"),
        )
    params = LogParameters(
        origin=ORIGIN, log_id=log_id, mmd=datetime.timedelta(hours=1), sth_frequency_count=2
    )
    return store, params


def test_more_sths_than_the_count_in_one_mmd_is_proof(tmp_path: Path) -> None:
    """Three distinct STHs inside one hour against a declared two per hour: the three heads are the proof."""
    store, params = heads_at(tmp_path, T0, T0 + 10 * MINUTE, T0 + 20 * MINUTE)
    audit = audit_frequency(store.history(params.log_id), params)
    assert audit.verdict is Verdict.VIOLATED
    (finding,) = audit.findings
    assert finding.count == 3
    assert finding.allowed == 2
    assert [head.timestamp for head in finding.heads] == [T0, T0 + 10 * MINUTE, T0 + 20 * MINUTE]
    assert {head.receipt.path_id for head in finding.heads} == {"p-0", "p-1", "p-2"}, (
        "each head keeps the receipt naming its stored signed response"
    )
    assert "RFC9162§4.10¶1" in finding.summary()


def test_one_burst_is_one_finding(tmp_path: Path) -> None:
    store, params = heads_at(tmp_path, *(T0 + step * MINUTE for step in range(6)))
    (finding,) = audit_frequency(store.history(params.log_id), params).findings
    assert finding.count == 6


@pytest.mark.parametrize(
    "stamps",
    [
        (T0, T0 + 30 * MINUTE),  # exactly the count
        (T0, T0 + 30 * MINUTE, T0 + 60 * MINUTE),  # one MMD apart: two half-open periods
        (T0, T0 + 30 * MINUTE, T0 + 30 * MINUTE),  # the same STH seen twice is one STH
    ],
)
def test_heads_within_the_declared_rate_hold(tmp_path: Path, stamps: tuple[int, ...]) -> None:
    store, params = heads_at(tmp_path, *stamps)
    assert audit_frequency(store.history(params.log_id), params).verdict is Verdict.HOLDS


def test_without_a_count_the_rate_is_unknown(tmp_path: Path) -> None:
    store, params = heads_at(tmp_path, T0, T0 + 1, T0 + 2)
    unknown = LogParameters(origin=ORIGIN, log_id=params.log_id, mmd=params.mmd)
    audit = audit_frequency(store.history(params.log_id), unknown)
    assert audit.verdict is Verdict.UNKNOWN
    assert "sth_frequency_count" in audit.unknown[0]
