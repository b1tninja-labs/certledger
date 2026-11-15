"""`cl.coverage-index`: the `certledger.coverage-index/1` artifact trustatlas reads instead of the store.

What "inspected" means is RFC 9162 section 8.2 paragraph 4 (fetch every entry under the STH, then confirm the
tree they make has the STH's hash, steps 3 and 5) and section 5.6 paragraphs 3 and 11 (entries are unsigned and
verified only through the Merkle Tree Hash). Section 5.6 paragraphs 7-9 are why an unread range is unwalked
and never absent. The heads are signed by throwaway keys and the leaves are synthetic octets, because the
completeness arithmetic is what is under test and no real log signs an arbitrary tree.
"""

from __future__ import annotations

import base64
import copy
import dataclasses
import json
import pathlib
from types import SimpleNamespace
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest
from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from ctspy import merkle

from certledger import (
    EntryRecord,
    EntryStore,
    FetchFailure,
    HeadRecord,
    HeadStore,
    KeyRing,
    LogWalk,
    WalkBudget,
    WalkReport,
    coverage,
)
from certledger.keys import LogPin
from certledger.logparams import LogParameterBook, LogParameters
from certledger.path import Exchange

ORIGIN = "https://log.coverage.test"
OTHER = "https://other.coverage.test"


def leaves(count: int) -> list[bytes]:
    return [b"synthetic leaf %d" % index for index in range(count)]


class Fetcher:
    """Serves `get-entries` from synthetic leaves, capped at `answer`, with failures at chosen starts."""

    def __init__(
        self,
        items: list[bytes],
        *,
        answer: int = 4,
        status_at: dict[int, int | None] | None = None,
        empty_at: tuple[int, ...] = (),
    ) -> None:
        self.items = items
        self.answer = answer
        self.status_at = status_at or {}
        self.empty_at = empty_at

    def fetch(self, url: str, *, method: str = "GET", body: bytes | None = None) -> Exchange:
        query = parse_qs(urlsplit(url).query)
        start, end = int(query["start"][0]), int(query["end"][0])
        receipt = dataclasses.replace(a_receipt("p-cov"), request_target=f"GET {url}")
        if start in self.status_at:
            failed = dataclasses.replace(receipt, status=self.status_at[start])
            raise FetchFailure(f"injected failure at {start}", receipt=failed)
        window = [] if start in self.empty_at else self.items[start : end + 1][: self.answer]
        payload = json.dumps(
            {"entries": [{"leaf_input": _b64(leaf), "extra_data": _b64(b"")} for leaf in window]}
        ).encode()
        return Exchange(status=200, reason="OK", headers=(), body=payload, receipt=receipt)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


@dataclasses.dataclass
class Log:
    pin: LogPin
    head: HeadRecord
    items: list[bytes]
    ring: KeyRing
    private: Any


def a_log(tmp_path: pathlib.Path, size: int, origin: str = ORIGIN) -> Log:
    private, spki, _ = ephemeral_log()
    items = leaves(size)
    ring = KeyRing.load(write_pins(tmp_path / origin.split("//")[1], [("cov", origin, spki)]))
    sth = sign_v1_head(private, 1_700_000_000_000, size, merkle.tree_hash(items))
    head = HeadStore().accept(sth, ring, origin=origin, receipt=a_receipt("p-head"))
    return Log(ring.pins[0], head, items, ring, private)


def walk(log: Log, store: EntryStore, fetcher: Fetcher, **kwargs: Any) -> WalkReport:
    budget = kwargs.pop("budget", None)
    return LogWalk(
        origin=log.pin.origin,
        log_id=log.pin.log_id,
        fetcher=fetcher,
        store=store,
        head=log.head,
        budget=budget,
    ).run(**kwargs)


def doc_for(log: Log, store: EntryStore, report: WalkReport | None) -> dict[str, Any]:
    walks = {} if report is None else {log.pin.log_id: report}
    return coverage.document([log.pin], heads={log.pin.log_id: log.head}, store=store, walks=walks)


def partial(tmp_path: pathlib.Path) -> tuple[Log, dict[str, Any]]:
    """20 entries, a 4-entry cap: held, 503, 404, empty, then the request budget runs out."""
    log = a_log(tmp_path, 20)
    store = EntryStore()
    fetcher = Fetcher(log.items, status_at={4: 503, 8: 404}, empty_at=(12,))
    report = walk(log, store, fetcher, budget=WalkBudget(requests=4, page=4))
    return log, doc_for(log, store, report)


def test_an_empty_store_gives_every_log_as_unwalked_and_never_absent(
    tmp_path: pathlib.Path,
) -> None:
    one, two = a_log(tmp_path, 7), a_log(tmp_path, 3, OTHER)
    store = EntryStore()
    doc = coverage.document(
        [one.pin, two.pin], heads={one.pin.log_id: one.head}, store=store, walks={}
    )
    assert coverage.validate(doc) == []
    rows = {row["origin"]: row for row in doc["logs"]}
    assert rows[ORIGIN]["state"] == "unwalked"
    assert rows[ORIGIN]["held"] == []
    assert [(r["start"], r["end"], r["reason"]) for r in rows[ORIGIN]["unwalked"]] == [
        (0, 7, "unfetched")
    ]
    assert rows[OTHER]["state"] == "no-head"
    assert rows[OTHER]["head"] is None
    for row in doc["logs"]:
        assert row["complete"] is False
        assert row["may_claim_absent"] is False
    assert [row["log_id"] for row in doc["logs"]] == sorted(row["log_id"] for row in doc["logs"])


def test_a_fully_walked_log_is_complete_because_its_root_matches(tmp_path: pathlib.Path) -> None:
    log = a_log(tmp_path, 10)
    store = EntryStore()
    report = walk(log, store, Fetcher(log.items, answer=3))
    assert report.complete
    row = doc_for(log, store, report)["logs"][0]
    assert row["state"] == "complete"
    assert row["complete"] is True
    assert row["held"] == [[0, 10]]
    assert row["unwalked"] == []
    assert row["held_root_hash"] == row["head"]["root_hash"] == log.head.root_hash.hex()
    assert row["head"]["path_id"] == "p-head"
    assert row["head"]["vantage"] == a_receipt().vantage
    # One walk is one path class: I5 still refuses absence (cl.multi-path is open).
    assert row["absence_basis"] == {"independent_path_classes": 1}
    assert row["may_claim_absent"] is False
    assert coverage.validate({"schema": coverage.SCHEMA, "limits": ["x"], "logs": [row]}) == []


def test_a_partial_walk_shows_exact_gaps_with_their_reasons(tmp_path: pathlib.Path) -> None:
    _, doc = partial(tmp_path)
    assert coverage.validate(doc) == []
    row = doc["logs"][0]
    assert row["state"] == "partial"
    assert row["held"] == [[0, 4]]
    assert [(r["start"], r["end"], r["reason"], r["status"]) for r in row["unwalked"]] == [
        (4, 8, "transient", 503),
        (8, 12, "refused", 404),
        (12, 16, "empty-within-tree", 200),
        (16, 20, "budget", None),
    ]
    assert row["unwalked"][0]["path_id"] == "p-cov"
    assert row["held_root_hash"] is not None
    assert row["held_root_hash"] != row["head"]["root_hash"]


def test_a_range_never_requested_is_unfetched_and_a_statusless_failure_is_unreachable(
    tmp_path: pathlib.Path,
) -> None:
    log = a_log(tmp_path, 12)
    store = EntryStore()
    report = walk(log, store, Fetcher(log.items, status_at={8: None}), start=4)
    row = doc_for(log, store, report)["logs"][0]
    assert row["held"] == [[4, 8]]
    assert [(r["start"], r["end"], r["reason"]) for r in row["unwalked"]] == [
        (0, 4, "unfetched"),
        (8, 12, "unreachable"),
    ]
    assert row["unwalked"][0]["path_id"] is None
    assert row["held_root_hash"] is None, "4..7 is not a tree, so no root may be quoted"


def test_an_unwalked_range_is_reported_as_unwalked_never_absent(tmp_path: pathlib.Path) -> None:
    """The row's named test. Every position under the head is held or unwalked with a reason; none is absent.

    RFC9162§5.6¶7-9: a short, partial or empty answer is legal, so an unread range says nothing about content.
    RFC9162§8.2¶4 step 5: only the tree hash of the fetched entries equalling the STH's says the log was read.
    """
    log, doc = partial(tmp_path)
    row = doc["logs"][0]
    size = log.head.tree_size
    covered = [(s, e) for s, e in row["held"]] + [(r["start"], r["end"]) for r in row["unwalked"]]
    assert sorted(covered)[0][0] == 0
    assert sum(e - s for s, e in covered) == size
    assert all(r["reason"] in coverage.REASONS for r in row["unwalked"])
    assert not any("absent" in r["reason"] for r in row["unwalked"])
    assert row["complete"] is False
    assert row["may_claim_absent"] is False

    # A producer that drops an unwalked range - turning "unread" into silence - is refused.
    dropped = copy.deepcopy(doc)
    del dropped["logs"][0]["unwalked"][1]
    assert any("in neither held nor unwalked" in p for p in coverage.validate(dropped))
    # A producer that relabels an unread range as held without the root is refused as complete.
    claimed = copy.deepcopy(doc)
    claimed["logs"][0].update(held=[[0, size]], unwalked=[], complete=True, state="complete")
    assert any("complete is true" in p for p in coverage.validate(claimed))
    # And absence over an unread range is refused whatever the path count says.
    absent = copy.deepcopy(doc)
    absent["logs"][0]["may_claim_absent"] = True
    absent["logs"][0]["absence_basis"]["independent_path_classes"] = 2
    assert any("trust model I5" in p for p in coverage.validate(absent))


def test_completeness_is_the_root_hash_never_a_count(tmp_path: pathlib.Path) -> None:
    """A store holding size-many leaves of another tree covers every position and is still not complete."""
    log = a_log(tmp_path, 6)
    store = EntryStore()
    for index in range(6):
        store.add(
            EntryRecord.from_bytes(
                log_id=log.pin.log_id,
                index=index,
                leaf_input=b"impostor %d" % index,
                extra_data=b"",
                receipt=a_receipt(),
            )
        )
    row = doc_for(log, store, None)["logs"][0]
    assert row["held"] == [[0, 6]]
    assert row["complete"] is False
    assert row["state"] == "partial"
    assert coverage.validate({"schema": coverage.SCHEMA, "limits": ["x"], "logs": [row]}) == []


def test_a_conflicted_walk_is_never_complete(tmp_path: pathlib.Path) -> None:
    log = a_log(tmp_path, 8)
    store = EntryStore()
    store.add(
        EntryRecord.from_bytes(
            log_id=log.pin.log_id,
            index=2,
            leaf_input=b"an earlier version of position 2",
            extra_data=b"",
            receipt=a_receipt(),
        )
    )
    report = walk(log, store, Fetcher(log.items))
    assert report.conflicted
    row = doc_for(log, store, report)["logs"][0]
    assert row["conflicted"] is True
    assert row["complete"] is False
    assert any(r["reason"] == "conflict" for r in row["unwalked"])
    assert coverage.validate({"schema": coverage.SCHEMA, "limits": ["x"], "logs": [row]}) == []


def test_the_head_says_whether_it_is_the_final_sth(tmp_path: pathlib.Path) -> None:
    log = a_log(tmp_path, 5)
    sth = sign_v1_head(log.private, 1_700_000_000_000, 5, log.head.root_hash)
    frozen = LogParameters(origin=log.pin.origin, log_id=log.pin.log_id).with_final_sth(
        sth, log.ring
    )
    open_ = LogParameters(origin=log.pin.origin, log_id=log.pin.log_id, frozen=False)
    store = EntryStore()

    def final(params: LogParameterBook | None) -> object:
        doc = coverage.document(
            [log.pin], heads={log.pin.log_id: log.head}, store=store, walks={}, params=params
        )
        return doc["logs"][0]["head"]["final_sth"]

    assert final(LogParameterBook(entries=(frozen,), source="t")) is True
    assert final(LogParameterBook(entries=(open_,), source="t")) is False
    assert final(LogParameterBook.empty()) is None
    assert final(None) is None


def test_document_refuses_a_head_or_walk_filed_under_another_log(tmp_path: pathlib.Path) -> None:
    one, two = a_log(tmp_path, 4), a_log(tmp_path, 4, OTHER)
    with pytest.raises(ValueError, match="head filed under"):
        coverage.document([one.pin], heads={one.pin.log_id: two.head}, store=EntryStore(), walks={})


def test_render_is_byte_stable(tmp_path: pathlib.Path) -> None:
    _, doc = partial(tmp_path)
    first = coverage.render(doc)
    assert first == coverage.render(json.loads(first))
    assert first.endswith(b"\n")
    assert coverage.validate(json.loads(first)) == []


def _complete_row(tmp_path: pathlib.Path) -> dict[str, Any]:
    log = a_log(tmp_path, 4)
    store = EntryStore()
    report = walk(log, store, Fetcher(log.items))
    row: dict[str, Any] = doc_for(log, store, report)["logs"][0]
    return row


def _wrap(*rows: Any) -> dict[str, Any]:
    return {"schema": coverage.SCHEMA, "limits": list(coverage.LIMITS), "logs": list(rows)}


def _with(row: dict[str, Any], **changes: Any) -> dict[str, Any]:
    out = copy.deepcopy(row)
    out.update(changes)
    return out


def _head(row: dict[str, Any], **changes: Any) -> dict[str, Any]:
    out = copy.deepcopy(row)
    out["head"].update(changes)
    return out


UNFETCHED = {
    "start": 0,
    "end": 4,
    "reason": "unfetched",
    "detail": "no walk is recorded for this log",
    "path_id": None,
    "vantage": None,
    "status": None,
}

# (case id, builder from `x.c`, a complete row, and `x.p`, the partial document's row, fragment a problem contains)
HOSTILE: list[tuple[str, Any, str]] = [
    ("not-a-mapping", lambda x: [x.c], "not an object"),
    ("wrong-schema", lambda x: {**_wrap(x.c), "schema": "coverage-index/1"}, "not 'certledger"),
    ("unknown-doc-key", lambda x: {**_wrap(x.c), "trusted": True}, "unknown key 'trusted'"),
    ("no-limits", lambda x: {**_wrap(x.c), "limits": []}, "limits"),
    ("logs-not-a-list", lambda x: {**_wrap(x.c), "logs": {"a": x.c}}, "logs is not a list"),
    ("log-not-object", lambda x: _wrap(x.c["origin"]), "not an object"),
    ("unknown-log-key", lambda x: _wrap(_with(x.c, all_certificates=True)), "unknown key"),
    ("missing-log-key", lambda x: _wrap({k: v for k, v in x.c.items() if k != "state"}), "missing"),
    ("bad-log-id", lambda x: _wrap(_with(x.c, log_id="AB" * 32)), "log_id"),
    ("duplicate-log", lambda x: _wrap(x.c, x.c), "second row"),
    ("unknown-head-key", lambda x: _wrap(_head(x.c, trusted=True)), "unknown key 'trusted'"),
    ("size-bool", lambda x: _wrap(_head(x.c, tree_size=True)), "tree_size"),
    ("size-negative", lambda x: _wrap(_head(x.c, tree_size=-1)), "tree_size"),
    ("no-vantage", lambda x: _wrap(_head(x.c, vantage="")), "receipt field vantage"),
    ("final-sth-string", lambda x: _wrap(_head(x.c, final_sth="yes")), "final_sth"),
    ("head-list", lambda x: _wrap(_with(x.c, head=[1])), "head is neither"),
    (
        "ranges-without-head",
        lambda x: _wrap(_with(x.c, head=None, state="no-head", complete=False)),
        "no head",
    ),
    ("held-not-pairs", lambda x: _wrap(_with(x.c, held=[[0, 2, 4]])), "held[0]"),
    ("held-empty-range", lambda x: _wrap(_with(x.c, held=[[2, 2], [0, 4]])), "held[0]"),
    ("held-unsorted", lambda x: _wrap(_with(x.p, held=[[3, 4], [0, 3]])), "not sorted"),
    ("held-past-head", lambda x: _wrap(_with(x.c, held=[[0, 5]])), "past the head"),
    (
        "overlap",
        lambda x: _wrap(_with(x.c, held=[[0, 4]], unwalked=[{**UNFETCHED, "end": 2}])),
        "overlap",
    ),
    ("hole", lambda x: _wrap(_with(x.c, held=[[0, 3]])), "in neither held nor unwalked"),
    (
        "reason-absent",
        lambda x: _wrap(
            _with(x.c, held=[], unwalked=[{**UNFETCHED, "reason": "absent"}], complete=False)
        ),
        "reason 'absent'",
    ),
    (
        "unhashable-reason",
        lambda x: _wrap(_with(x.c, held=[], unwalked=[{**UNFETCHED, "reason": ["budget"]}])),
        "reason",
    ),
    (
        "unfetched-with-receipt",
        lambda x: _wrap(
            _with(
                x.c,
                held=[],
                unwalked=[{**UNFETCHED, "path_id": "p", "status": 200}],
                complete=False,
                state="unwalked",
            )
        ),
        "never requested",
    ),
    (
        "unknown-range-key",
        lambda x: _wrap(_with(x.c, held=[], unwalked=[{**UNFETCHED, "entries": 0}])),
        "unknown key 'entries'",
    ),
    (
        "status-out-of-range",
        lambda x: _wrap(
            _with(x.c, held=[], unwalked=[{**UNFETCHED, "reason": "budget", "status": 9000}])
        ),
        "status 9000",
    ),
    (
        "complete-root-mismatch",
        lambda x: _wrap(_with(x.c, held_root_hash="0" * 64)),
        "complete is true",
    ),
    (
        "complete-by-count",
        lambda x: _wrap(_with(x.p, held=[[0, 20]], unwalked=[], complete=True, state="complete")),
        "complete is true",
    ),
    (
        "complete-while-conflicted",
        lambda x: _wrap(_with(x.c, conflicted=True)),
        "complete is true",
    ),
    (
        "complete-denied",
        lambda x: _wrap(_with(x.c, complete=False, state="partial")),
        "complete is false",
    ),
    (
        "absence-single-path",
        lambda x: _wrap(_with(x.c, may_claim_absent=True)),
        "trust model I5",
    ),
    (
        "absence-basis-forged-type",
        lambda x: _wrap(_with(x.c, absence_basis={"independent_path_classes": "2"})),
        "independent_path_classes",
    ),
    ("state-lies", lambda x: _wrap(_with(x.p, state="complete")), "state is 'complete'"),
    ("state-unknown", lambda x: _wrap(_with(x.c, state="walked")), "not one of"),
    ("bool-as-flag", lambda x: _wrap(_with(x.c, conflicted=0)), "conflicted is not true"),
]


@pytest.mark.parametrize(("case", "build", "fragment"), HOSTILE, ids=[item[0] for item in HOSTILE])
def test_validate_refuses_each_hostile_or_malformed_shape_without_raising(
    case: str, build: Any, fragment: str, tmp_path: pathlib.Path
) -> None:
    complete = _complete_row(tmp_path / "c")
    _, doc = partial(tmp_path / "p")
    problems = coverage.validate(build(SimpleNamespace(c=complete, p=doc["logs"][0])))
    assert any(fragment in problem for problem in problems), (case, problems)


def test_validate_accepts_absence_only_with_two_path_classes_and_a_complete_walk(
    tmp_path: pathlib.Path,
) -> None:
    """The contract already carries the multi-path case, so `cl.multi-path` can fill it without a /2."""
    row = _with(
        _complete_row(tmp_path),
        may_claim_absent=True,
        absence_basis={"independent_path_classes": 2},
    )
    assert coverage.validate(_wrap(row)) == []


def test_validate_never_raises_on_arbitrary_json_shapes() -> None:
    shapes: list[Any] = [None, 1, "x", [], {}, {"schema": coverage.SCHEMA}]
    shapes += [{"schema": coverage.SCHEMA, "limits": ["x"], "logs": [value]} for value in shapes]
    shapes.append(
        {"schema": coverage.SCHEMA, "limits": ["x"], "logs": [dict.fromkeys(coverage._LOG_KEYS)]}
    )
    for shape in shapes:
        assert isinstance(coverage.validate(shape), list)


def test_the_example_in_the_schema_document_validates() -> None:
    """`docs/coverage-index-1.md` is the schema in prose; its example must stay a document `validate` accepts."""
    text = (pathlib.Path(__file__).parent.parent / "docs" / "coverage-index-1.md").read_text(
        encoding="utf-8"
    )
    example = json.loads(text.split("```json\n", 1)[1].split("\n```", 1)[0])
    assert coverage.validate(example) == []
    assert {row["state"] for row in example["logs"]} == set(coverage.STATES)
    assert example["limits"] == list(coverage.LIMITS)
