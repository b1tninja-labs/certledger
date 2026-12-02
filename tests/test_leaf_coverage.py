"""`cl.leaf-coverage-grade`: a grade carries curve counts and never covers an unscreened curve.

Inputs are synthetic. Nothing here reads a log, a shard, or a key. A grade is a population fact.
It stores no verdict about any key.
"""

from __future__ import annotations

import json
import pathlib
from types import SimpleNamespace
from typing import Any

import pytest

from certledger import leafcoverage
from certledger.leafcoverage import grade

H = "ab" * 32
H2 = "cd" * 32
ORIGIN = "https://ct.example.test/log"
_FORBIDDEN = frozenset(
    {
        "finding",
        "findings",
        "no_weak_keys",
        "private",
        "recovered",
        "strong",
        "verdict",
        "weak",
        "weak_key",
        "weak_keys",
    }
)


def _issuer(*, authenticated: bool = True) -> dict[str, Any]:
    return {"spki_sha256": H2, "authenticated": authenticated}


def _log(size: int = 100, *, head: bool = True) -> dict[str, Any]:
    body: dict[str, Any] = {"log_id": H, "origin": ORIGIN, "head": None}
    if head:
        body["head"] = {"tree_size": size, "root_hash": H2, "timestamp": 1_700_000_000_000}
    return body


def _window(size: int = 100, **extra: Any) -> dict[str, Any]:
    return {"start": 0, "end": size, **extra}


def _keys(value: object) -> set[str]:
    found: set[str] = set()
    if isinstance(value, dict):
        for key, item in value.items():
            found.add(str(key))
            found.update(_keys(item))
    elif isinstance(value, list):
        for item in value:
            found.update(_keys(item))
    return found


def _coverage_row(*, state: str = "complete", conflicted: bool = False) -> dict[str, Any]:
    complete = state == "complete" and not conflicted
    if complete:
        held: list[list[int]] = [[0, 100]]
        unwalked: list[dict[str, Any]] = []
    elif conflicted:
        held = [[0, 100]]
        unwalked = []
        state = "partial"
        complete = False
    else:
        held = [[0, 40]]
        unwalked = [
            {
                "start": 40,
                "end": 100,
                "reason": "budget",
                "detail": "the monitor stopped",
                "path_id": "p-synthetic",
                "vantage": "local:example:loopback:unknown-as",
                "status": None,
            }
        ]
    return {
        "log_id": H,
        "origin": ORIGIN,
        "head": {"tree_size": 100, "root_hash": H2, "timestamp": 1_700_000_000_000},
        "held": held,
        "unwalked": unwalked,
        "state": state,
        "complete": complete,
        "conflicted": conflicted,
    }


def test_a_verdict_carries_its_curve_counts_and_never_covers_an_unscreened_curve() -> None:
    """P-256 is unscreened. A P-256-only issuer is not covered for P-384 either."""
    counts = {"P-256": 5, "P-384": 0}
    verdict = grade(_issuer(), _log(), _window(), counts)
    assert verdict.curve_counts == counts
    assert verdict.walk == "complete"
    assert verdict.for_curve("P-256").count == 5
    assert verdict.for_curve("P-256").covered is False
    assert verdict.for_curve("P-256").reason == "unscreened"
    assert verdict.for_curve("P-384").count == 0
    assert verdict.for_curve("P-384").covered is False
    assert verdict.for_curve("P-384").reason == "not-on-curve"
    document = verdict.document()
    assert document["curve_counts"] == counts
    assert _keys(document).isdisjoint(_FORBIDDEN)
    assert not hasattr(verdict, "weak")
    assert not hasattr(verdict, "strong")
    assert not hasattr(verdict, "no_weak_keys")
    assert leafcoverage.validate(document) == []
    assert "P-384" in leafcoverage.SCREENER_CURVES
    assert "P-256" not in leafcoverage.SCREENER_CURVES

    mixed = {"P-256": 5, "P-384": 2}
    screened = grade(_issuer(), _log(), _window(), mixed)
    assert screened.curve_counts == mixed
    assert screened.for_curve("P-384").covered is True
    assert screened.for_curve("P-384").reason == "screener-reads"
    assert screened.for_curve("P-256").covered is False
    assert screened.for_curve("P-256").reason == "unscreened"
    screened_doc = screened.document()
    assert _keys(screened_doc).isdisjoint(_FORBIDDEN)
    assert leafcoverage.validate(screened_doc) == []


def test_gaps_or_a_partial_window_are_unwalked_even_when_p384_keys_were_counted() -> None:
    counts = {"P-256": 1, "P-384": 4}
    gapped = grade(
        _issuer(),
        _log(),
        _window(),
        counts,
        gaps=[{"start": 10, "end": 20, "reason": "budget"}],
    )
    assert gapped.walk == "unwalked"
    assert gapped.for_curve("P-384").covered is False
    assert gapped.for_curve("P-384").reason == "unwalked"
    assert gapped.curve_counts == counts
    assert [(item.start, item.end, item.reason) for item in gapped.unwalked] == [(10, 20, "budget")]

    short = grade(_issuer(), _log(), _window(40), counts)
    assert short.walk == "unwalked"
    assert short.window.partial is True
    assert short.for_curve("P-384").covered is False
    assert [(item.start, item.end, item.reason) for item in short.unwalked] == [
        (40, 100, "partial-window")
    ]

    flagged = grade(_issuer(), _log(), _window(partial=True), counts)
    assert flagged.walk == "unwalked"
    assert flagged.window.partial is True
    assert flagged.unwalked == ()
    assert flagged.for_curve("P-384").covered is False
    assert leafcoverage.validate(gapped.document()) == []
    assert leafcoverage.validate(short.document()) == []
    assert leafcoverage.validate(flagged.document()) == []


def test_a_coverage_index_row_that_is_not_complete_keeps_the_grade_unwalked() -> None:
    counts = {"P-256": 0, "P-384": 3}
    partial = grade(_issuer(), _log(), _window(), counts, coverage=_coverage_row(state="partial"))
    assert partial.walk == "unwalked"
    assert partial.window.partial is True
    assert partial.for_curve("P-384").covered is False
    assert any(item.reason == "budget" for item in partial.unwalked)

    conflicted = grade(
        _issuer(),
        _log(),
        _window(),
        counts,
        coverage=_coverage_row(conflicted=True),
    )
    assert conflicted.walk == "unwalked"
    assert conflicted.for_curve("P-384").covered is False
    assert conflicted.unwalked == ()

    finished = grade(_issuer(), _log(), _window(), counts, coverage=_coverage_row())
    assert finished.walk == "complete"
    assert finished.for_curve("P-384").covered is True
    assert finished.for_curve("P-256").covered is False
    sliced = grade(_issuer(), _log(), _window(40), counts, coverage=_coverage_row())
    assert sliced.walk == "unwalked"
    assert sliced.for_curve("P-384").covered is False

    downgraded = grade(
        _issuer(),
        _log(),
        _window(),
        counts,
        gaps=[{"start": 0, "end": 1, "reason": "unfetched"}],
        coverage=_coverage_row(),
    )
    assert downgraded.walk == "unwalked"
    assert downgraded.for_curve("P-384").covered is False
    assert leafcoverage.validate(partial.document()) == []
    assert leafcoverage.validate(conflicted.document()) == []
    assert leafcoverage.validate(finished.document()) == []
    assert leafcoverage.validate(sliced.document()) == []
    assert leafcoverage.validate(downgraded.document()) == []


def test_unscreenable_classes_and_a_chain_asserted_issuer_stay_uncovered_as_keys() -> None:
    verdict = grade(
        _issuer(authenticated=False),
        _log(),
        _window(),
        {"P-256": 0, "P-384": 2},
        unscreenable={"rsa": 4, "compressed": 1},
    )
    assert verdict.issuer.authenticated is False
    assert verdict.for_curve("P-384").covered is True
    assert verdict.for_curve("rsa").covered is False
    assert verdict.for_curve("rsa").reason == "unscreened"
    assert verdict.for_curve("compressed").covered is False
    assert verdict.document()["issuer"]["authenticated"] is False
    assert leafcoverage.validate(verdict.document()) == []


def test_a_not_before_window_on_a_whole_tree_stays_that_window() -> None:
    window = _window(
        not_before_from="2025-01-01T00:00:00Z",
        not_before_to="2026-01-01T00:00:00Z",
    )
    verdict = grade(_issuer(), _log(), window, {"P-256": 0, "P-384": 1})
    assert verdict.walk == "complete"
    assert verdict.window.not_before_from == "2025-01-01T00:00:00Z"
    assert verdict.for_curve("P-384").covered is True
    assert leafcoverage.validate(verdict.document()) == []


def test_an_empty_tree_or_a_missing_head_covers_nothing() -> None:
    empty = grade(_issuer(), _log(0), {"start": 0, "end": 0}, {"P-256": 0, "P-384": 0})
    assert empty.walk == "unwalked"
    assert empty.for_curve("P-384").covered is False
    missing = grade(
        _issuer(),
        _log(head=False),
        {"start": 0, "end": 0},
        {"P-256": 0, "P-384": 4},
    )
    assert missing.walk == "no-head"
    assert missing.for_curve("P-384").covered is False
    assert missing.for_curve("P-384").reason == "no-head"
    assert missing.curve_counts["P-384"] == 4
    assert leafcoverage.validate(empty.document()) == []
    assert leafcoverage.validate(missing.document()) == []


def test_render_is_byte_stable() -> None:
    document = grade(_issuer(), _log(), _window(), {"P-256": 5, "P-384": 0}).document()
    text = leafcoverage.render(document)
    assert text == leafcoverage.render(json.loads(text))
    assert text.endswith("\n")
    assert leafcoverage.validate(json.loads(text)) == []


def test_a_caller_cannot_attach_a_key_verdict_or_omit_a_counted_curve() -> None:
    with pytest.raises(ValueError, match="no_weak_keys"):
        grade(
            {**_issuer(), "no_weak_keys": True},
            _log(),
            _window(),
            {"P-256": 1, "P-384": 1},
        )
    with pytest.raises(ValueError, match="P-256 and P-384"):
        grade(_issuer(), _log(), _window(), {"P-256": 1})
    with pytest.raises(ValueError, match="overlap"):
        grade(
            _issuer(),
            _log(),
            _window(),
            {"P-256": 0, "P-384": 1},
            gaps=[
                {"start": 0, "end": 20, "reason": "budget"},
                {"start": 10, "end": 30, "reason": "unfetched"},
            ],
        )


def _good() -> dict[str, Any]:
    return grade(_issuer(), _log(), _window(), {"P-256": 5, "P-384": 2}).document()


def _without(document: dict[str, Any], key: str) -> dict[str, Any]:
    return {k: v for k, v in document.items() if k != key}


HOSTILE: list[tuple[str, Any, str]] = [
    ("not-object", lambda x: [x.d], "not an object"),
    ("wrong-schema", lambda x: {**x.d, "schema": "leaf-coverage/1"}, "not 'certledger"),
    ("a-verdict-rides-along", lambda x: {**x.d, "no_weak_keys": True}, "no_weak_keys"),
    ("a-weak-field-rides-along", lambda x: {**x.d, "weak": False}, "weak"),
    ("a-strong-field-rides-along", lambda x: {**x.d, "strong": True}, "strong"),
    ("p256-marked-covered", lambda x: _cover(x.d, "P-256", True), "uncovered"),
    ("p384-zero-marked-covered", lambda x: _zero_p384_covered(x.d), "uncovered"),
    ("complete-with-a-gap", lambda x: _add_gap(x.d), "unwalked"),
    ("partial-window-called-complete", lambda x: _shrink(x.d), "whole signed tree"),
    ("curve-omitted", lambda x: {**x.d, "curve_counts": {"P-384": 2}}, "P-256"),
    ("limits-rewritten", lambda x: {**x.d, "limits": ["no weak keys"]}, "limits"),
    ("missing-walk", lambda x: _without(x.d, "walk"), "walk"),
]


def _cover(document: dict[str, Any], curve: str, covered: bool) -> dict[str, Any]:
    curves = []
    for row in document["curves"]:
        if row["curve"] == curve:
            curves.append({**row, "covered": covered, "reason": "screener-reads"})
        else:
            curves.append(row)
    return {**document, "curves": curves}


def _zero_p384_covered(document: dict[str, Any]) -> dict[str, Any]:
    curves = []
    for row in document["curves"]:
        if row["curve"] == "P-384":
            curves.append({**row, "count": 0, "covered": True, "reason": "screener-reads"})
        else:
            curves.append(row)
    return {
        **document,
        "curve_counts": {**document["curve_counts"], "P-384": 0},
        "curves": curves,
    }


def _add_gap(document: dict[str, Any]) -> dict[str, Any]:
    return {
        **document,
        "unwalked": [{"start": 10, "end": 20, "reason": "budget"}],
    }


def _shrink(document: dict[str, Any]) -> dict[str, Any]:
    return {**document, "window": {**document["window"], "end": 40, "partial": False}}


@pytest.mark.parametrize(("case", "build", "fragment"), HOSTILE, ids=[item[0] for item in HOSTILE])
def test_each_overclaiming_grade_is_refused_without_raising(
    case: str, build: Any, fragment: str
) -> None:
    problems = leafcoverage.validate(build(SimpleNamespace(d=_good())))
    assert problems
    assert any(fragment in problem for problem in problems), (case, problems)


def test_validate_never_raises_on_arbitrary_shapes() -> None:
    shapes: list[Any] = [None, 1, True, "x", [], {}, {"schema": leafcoverage.SCHEMA}]
    for shape in shapes:
        assert isinstance(leafcoverage.validate(shape), list)


def test_the_example_in_the_schema_document_validates() -> None:
    text = (pathlib.Path(__file__).parent.parent / "docs" / "leaf-coverage-1.md").read_text(
        encoding="utf-8"
    )
    example = json.loads(text.split("```json\n", 1)[1].split("\n```", 1)[0])
    assert leafcoverage.validate(example) == []
    by_curve = {row["curve"]: row for row in example["curves"]}
    assert example["curve_counts"]["P-256"] > 0
    assert example["curve_counts"]["P-384"] == 0
    assert by_curve["P-256"]["covered"] is False
    assert by_curve["P-384"]["covered"] is False
    assert example["walk"] == "complete"
    assert example["limits"] == list(leafcoverage.LIMITS)
