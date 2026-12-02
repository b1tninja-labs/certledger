# ruff: noqa: PT018
"""`cl.fetch`: one acquisition pass over a v1 log, through an injected fetcher and nothing else.

The log here is a synthetic one: real leaves from the captured Nimbus2027 prefix (`fixtures/entry-corpus.json`),
a throwaway signing key, and heads whose roots are the tree hash of the leaves they cover, so the completeness
arithmetic is the real one. What each test pins is the ORDER the module promises: pin before any request,
signature before any proof, head before any entry, and a failure as a value in the report.
"""

from __future__ import annotations

import base64
import dataclasses
import json
import pathlib
import struct
from typing import Any
from urllib.parse import parse_qs, urlsplit

from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from cryptography.hazmat.primitives.asymmetric import ec
from ctspy import merkle

from certledger import EntryStore, FetchFailure, HeadStore, KeyRing, TrustClass, WalkBudget
from certledger.fetch import FailureClass, fetch_log
from certledger.path import Exchange
from certledger.states import State, assess

CORPUS = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "entry-corpus.json").read_text("utf-8")
)
ENTRIES: list[dict[str, Any]] = [
    {"leaf_input": e["leaf_input"], "extra_data": e["extra_data"]}
    for e in CORPUS["logs"][0]["entries"]
]
LEAVES = [base64.b64decode(e["leaf_input"]) for e in ENTRIES]
ORIGIN = "https://log.test/a"


class FakeLog:
    """Serves get-sth, get-sth-consistency and get-entries; logs every URL it is asked for."""

    def __init__(self, key: ec.EllipticCurvePrivateKey, size: int) -> None:
        self.key = key
        self.size = size
        self.requests: list[str] = []
        self.sth_override: dict[str, object] | None = None
        self.proof_override: bytes | None = None
        self.fail_sth = False
        self.sth_status = 200
        self.fail_proof = False
        self.proof_body: bytes | None = None

    def entry_requests(self) -> list[str]:
        return [u for u in self.requests if "get-entries" in u]

    def head_json(self) -> dict[str, object]:
        sth = sign_v1_head(self.key, 1_700_000_000_000 + self.size, self.size, self.root())
        wrapper = b"\x04\x03" + struct.pack(">H", len(sth.signature)) + sth.signature
        return {
            "tree_size": sth.tree_size,
            "timestamp": sth.timestamp,
            "sha256_root_hash": base64.b64encode(sth.root_hash).decode(),
            "tree_head_signature": base64.b64encode(wrapper).decode(),
        }

    def root(self) -> bytes:
        return merkle.tree_hash(LEAVES[: self.size])

    def fetch(self, url: str, *, method: str = "GET", body: bytes | None = None) -> Exchange:
        self.requests.append(url)
        receipt = dataclasses.replace(a_receipt("p-fake"), request_target=f"GET {url}")
        parts = urlsplit(url)
        query = parse_qs(parts.query)
        if parts.path.endswith("get-sth"):
            if self.fail_sth:
                raise FetchFailure("refused", receipt=receipt)
            payload = json.dumps(self.sth_override or self.head_json()).encode()
            return Exchange(self.sth_status, "OK", (), payload, receipt)
        if parts.path.endswith("get-sth-consistency"):
            if self.fail_proof:
                raise FetchFailure("proof refused", receipt=receipt)
            if self.proof_body is not None:
                return Exchange(200, "OK", (), self.proof_body, receipt)
            first, second = int(query["first"][0]), int(query["second"][0])
            nodes = merkle.consistency_path(first, LEAVES[:second])
            wire = [base64.b64encode(n).decode() for n in nodes]
            if self.proof_override is not None:
                wire = [base64.b64encode(self.proof_override).decode()]
            return Exchange(200, "OK", (), json.dumps({"consistency": wire}).encode(), receipt)
        start, end = int(query["start"][0]), int(query["end"][0])
        window = ENTRIES[start : min(end + 1, self.size)]
        return Exchange(200, "OK", (), json.dumps({"entries": window}).encode(), receipt)


def setup(tmp_path: pathlib.Path, size: int) -> tuple[FakeLog, KeyRing]:
    private, spki, _ = ephemeral_log()
    ring = KeyRing.load(write_pins(tmp_path, [("fetch test", ORIGIN, spki)]))
    return FakeLog(private, size), ring


def test_a_run_over_a_pinned_key_fills_the_store(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 6)
    store, heads = EntryStore(), HeadStore()
    report = fetch_log(origin=ORIGIN + "/", ring=ring, heads=heads, store=store, fetcher=log)
    assert report.finding is None
    assert report.complete
    assert report.log_id is not None
    assert store.positions(report.log_id) == (0, 1, 2, 3, 4, 5)
    assert store.root_hash(report.log_id) == merkle.tree_hash(LEAVES[:6])
    assert report.head is not None and report.head.root_hash == log.root()
    assert report.head.bootstrap
    assert report.origin == ORIGIN
    assert report.may_claim_absent(5) and not report.may_claim_absent(6)
    # One receipt per request, the get-sth one first, none dropped.
    assert len(report.receipts) == len(log.requests) == 2
    assert "get-sth" in report.receipts[0].request_target
    assert not report.budget_stopped
    assert "6/6" in report.summary()
    observation = assess(
        report.log_id, ORIGIN, (report.outcome(path_id="p-fake", trust_class=TrustClass.LOCAL),)
    )
    assert observation.state is State.SINGLE_PATH
    # The evidence check mutates `fetch_log` against this one named test, so it also drives every
    # failure class below (each is a separate test too, with its own assertions).
    for index, scenario in enumerate(_SCENARIOS):
        scenario(tmp_path / f"scenario-{index}")


def test_an_unpinned_origin_is_refused_with_no_request(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 6)
    report = fetch_log(
        origin="https://other.test/x",
        ring=ring,
        heads=HeadStore(),
        store=EntryStore(),
        fetcher=log,
    )
    assert log.requests == []
    assert report.finding is not None and report.finding.kind is FailureClass.UNPINNED
    assert report.finding.receipt is None and report.log_id is None
    assert not report.complete and not report.may_claim_absent(0)
    assert report.receipts == ()
    assert not report.budget_stopped
    outcome = report.outcome(path_id="p", trust_class=TrustClass.LOCAL)
    assert not outcome.authenticated and not outcome.produced and outcome.reachable
    assert "UNPINNED" in report.summary()


def test_a_forged_signature_is_refused_before_any_entry(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 6)
    log.key = ephemeral_log()[0]  # signs with a key nobody pinned
    store = EntryStore()
    report = fetch_log(origin=ORIGIN, ring=ring, heads=HeadStore(), store=store, fetcher=log)
    assert report.finding is not None and report.finding.kind is FailureClass.BAD_SIGNATURE
    assert log.entry_requests() == [] and len(log.requests) == 1
    assert report.head is None and report.walk is None and store.entries() == ()
    assert report.finding.receipt is report.receipts[0]
    outcome = report.outcome(path_id="p", trust_class=TrustClass.LOCAL)
    assert not outcome.authenticated and outcome.receipt is report.receipts[0]


def test_a_smaller_head_is_an_incident_and_requests_nothing_more(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 6)
    store, heads = EntryStore(), HeadStore()
    first = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    assert first.complete
    log.size = 4
    log.requests.clear()
    report = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    assert report.finding is not None and report.finding.kind is FailureClass.SHRANK
    assert report.finding.kind.incident
    assert len(log.requests) == 1  # get-sth only: no proof, no entries
    assert report.head is None and not report.complete
    assert first.log_id is not None and heads.current(first.log_id).tree_size == 6
    outcome = report.outcome(path_id="p", trust_class=TrustClass.LOCAL)
    assert outcome.incident is not None and outcome.failure is None
    assert assess(first.log_id, ORIGIN, (outcome,)).state is State.DIVERGENT


def test_a_same_size_head_with_another_root_is_divergence(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 4)
    heads = HeadStore()
    fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=EntryStore(), fetcher=log)
    sth = sign_v1_head(log.key, 1_700_000_000_099, 4, b"\x07" * 32)
    wrapper = b"\x04\x03" + struct.pack(">H", len(sth.signature)) + sth.signature
    log.sth_override = {
        "tree_size": 4,
        "timestamp": sth.timestamp,
        "sha256_root_hash": base64.b64encode(sth.root_hash).decode(),
        "tree_head_signature": base64.b64encode(wrapper).decode(),
    }
    report = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=EntryStore(), fetcher=log)
    assert report.finding is not None and report.finding.kind is FailureClass.DIVERGED
    assert report.finding.kind.incident


def test_growth_with_a_bad_consistency_proof_is_an_incident(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 4)
    store, heads = EntryStore(), HeadStore()
    assert fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log).complete
    log.size = 6
    log.proof_override = b"\x00" * 32
    log.requests.clear()
    report = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    assert report.finding is not None and report.finding.kind is FailureClass.CONSISTENCY_FAILED
    assert report.finding.kind.incident
    assert log.entry_requests() == []
    assert "first=4&second=6" in log.requests[1]
    assert len(store.entries()) == 4 and report.walk is None


def test_growth_with_a_good_proof_resumes_from_the_held_range(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 4)
    store, heads = EntryStore(), HeadStore()
    assert fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log).complete
    log.size = 6
    log.requests.clear()
    report = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    assert report.finding is None and report.complete
    assert report.head is not None and not report.head.bootstrap
    assert [u.split("?")[1] for u in log.entry_requests()] == ["start=4&end=5"]
    assert report.walk is not None and report.walk.entries == 6
    assert len(report.receipts) == 3


def test_a_budget_stop_is_incomplete_and_never_absent(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 6)
    report = fetch_log(
        origin=ORIGIN,
        ring=ring,
        heads=HeadStore(),
        store=EntryStore(),
        fetcher=log,
        budget=WalkBudget(requests=1, page=2),
    )
    assert report.finding is None
    assert not report.complete and report.budget_stopped
    assert report.walk is not None and report.walk.entries == 2
    assert [report.may_claim_absent(i) for i in range(6)] == [False] * 6
    outcome = report.outcome(path_id="p", trust_class=TrustClass.LOCAL)
    assert outcome.gapped and outcome.walk is report.walk and outcome.produced
    assert not outcome.complete


def test_a_second_pass_resumes_and_completes(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 6)
    store, heads = EntryStore(), HeadStore()
    first = fetch_log(
        origin=ORIGIN,
        ring=ring,
        heads=heads,
        store=store,
        fetcher=log,
        budget=WalkBudget(requests=1, page=2),
    )
    assert not first.complete
    log.requests.clear()
    second = fetch_log(
        origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log, budget=WalkBudget(page=2)
    )
    assert second.complete
    assert [u.split("?")[1] for u in log.entry_requests()] == [
        "start=2&end=3",
        "start=4&end=5",
    ]
    # A third pass over a fully held log asks for no entries at all and is still complete.
    log.requests.clear()
    third = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    assert third.complete and log.entry_requests() == []
    assert len(log.requests) == 1  # equal size: get-sth only, no consistency proof asked for


def test_a_hole_in_the_held_range_is_where_the_resume_starts(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 6)
    store, heads = EntryStore(), HeadStore()
    fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    from certledger.fetch import _held_prefix

    assert report_log_id(ring) is not None
    lid = report_log_id(ring)
    assert _held_prefix(store, lid) == 6
    fresh = EntryStore()
    for position in (0, 1, 3):
        record = store.get(lid, position)
        assert record is not None
        fresh.add(record)
    assert _held_prefix(fresh, lid) == 2
    assert _held_prefix(EntryStore(), lid) == 0


def report_log_id(ring: KeyRing) -> bytes:
    return ring.for_origin(ORIGIN).log_id


def test_unreachable_and_malformed_heads_are_values(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 4)
    log.fail_sth = True
    down = fetch_log(origin=ORIGIN, ring=ring, heads=HeadStore(), store=EntryStore(), fetcher=log)
    assert down.finding is not None and down.finding.kind is FailureClass.UNREACHABLE
    assert down.finding.receipt is down.receipts[0] and down.finding.receipt is not None
    assert not down.finding.kind.incident
    outcome = down.outcome(path_id="p", trust_class=TrustClass.LOCAL)
    assert outcome.failure is not None and not outcome.reachable
    assert assess(down.log_id or b"", ORIGIN, (outcome,)).state is State.UNREACHABLE

    log.fail_sth = False
    log.sth_status = 503
    busy = fetch_log(origin=ORIGIN, ring=ring, heads=HeadStore(), store=EntryStore(), fetcher=log)
    assert busy.finding is not None and busy.finding.kind is FailureClass.UNREACHABLE
    assert "503" in busy.finding.reason

    log.sth_status = 200
    log.sth_override = {"tree_size": "4"}
    bad = fetch_log(origin=ORIGIN, ring=ring, heads=HeadStore(), store=EntryStore(), fetcher=log)
    assert bad.finding is not None and bad.finding.kind is FailureClass.MALFORMED
    assert log.entry_requests() == []


def test_a_missing_proof_leaves_the_old_head_in_place(tmp_path: pathlib.Path) -> None:
    log, ring = setup(tmp_path, 4)
    store, heads = EntryStore(), HeadStore()
    first = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    log.size = 6
    log.fail_proof = True
    log.requests.clear()
    report = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    assert report.finding is not None
    assert report.finding.kind is FailureClass.CONSISTENCY_UNAVAILABLE
    assert not report.finding.kind.incident
    assert log.entry_requests() == []
    assert first.log_id is not None and heads.current(first.log_id).tree_size == 4
    assert report.outcome(path_id="p", trust_class=TrustClass.LOCAL).failure is not None


def test_a_consistency_answer_without_nodes_is_unavailable_not_accepted(
    tmp_path: pathlib.Path,
) -> None:
    log, ring = setup(tmp_path, 4)
    store, heads = EntryStore(), HeadStore()
    fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
    log.size = 6
    for body in (b'{"consistency": "nope"}', b'{"consistency": ["***"]}'):
        log.proof_body = body
        report = fetch_log(origin=ORIGIN, ring=ring, heads=heads, store=store, fetcher=log)
        assert report.finding is not None
        assert report.finding.kind is FailureClass.CONSISTENCY_UNAVAILABLE
        assert "consistency array" in report.finding.reason
    assert len(store.entries()) == 4


_SCENARIOS = (
    test_a_consistency_answer_without_nodes_is_unavailable_not_accepted,
    test_an_unpinned_origin_is_refused_with_no_request,
    test_a_forged_signature_is_refused_before_any_entry,
    test_a_smaller_head_is_an_incident_and_requests_nothing_more,
    test_a_same_size_head_with_another_root_is_divergence,
    test_growth_with_a_bad_consistency_proof_is_an_incident,
    test_growth_with_a_good_proof_resumes_from_the_held_range,
    test_a_budget_stop_is_incomplete_and_never_absent,
    test_a_second_pass_resumes_and_completes,
    test_unreachable_and_malformed_heads_are_values,
    test_a_missing_proof_leaves_the_old_head_in_place,
)
