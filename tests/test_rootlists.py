"""Agreement across get-roots lists. One log is not enough."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

from certledger.rootlists import (
    INDEPENDENT_LOGS,
    INDEPENDENT_OPERATORS,
    different_subjects,
    fill_subjects,
    list_agreement,
    load_root_view,
    matrix,
)

_LOG = "ab" * 32
_OTHER = "cd" * 32
_THIRD = "ef" * 32
_SHARED = "11" * 32
_ALONE = "22" * 32


def test_a_shared_key_is_listed_when_the_subjects_differ() -> None:
    one = "aa" * 32
    two = "bb" * 32
    same = "cc" * 32
    key = "11" * 32
    other = "22" * 32
    rows = different_subjects(
        {one: "CN=One", two: "CN=Two", same: "CN=One"},
        {one: key, two: key, same: other},
    )
    assert rows == [
        {
            "subject_spki_sha256": key,
            "certificates": [
                {"sha256": one, "subject": "CN=One"},
                {"sha256": two, "subject": "CN=Two"},
            ],
        }
    ]
    assert (
        different_subjects(
            {one: "CN=One", two: "CN=One"},
            {one: key, two: key},
        )
        == []
    )


def test_two_lists_corroborate_and_one_list_stays_one_log() -> None:
    agreement = list_agreement(
        {
            _LOG: frozenset({_SHARED, _ALONE}),
            _OTHER: frozenset({_SHARED}),
            _THIRD: frozenset(),
        }
    )
    assert INDEPENDENT_LOGS == 2
    assert agreement == {
        "logs": 3,
        "certificates": 2,
        "corroborated": 1,
        "one_log": 1,
        "independent_logs": 2,
    }


def test_a_certificate_on_some_lists_sits_between_every_and_one() -> None:
    on_all = "11" * 32
    on_two = "22" * 32
    on_one = "33" * 32
    built = matrix(
        [
            _log("Google", "a", "aa" * 32, {on_all, on_two, on_one}),
            _log("Google", "b", "bb" * 32, {on_all, on_two}),
            _log("Google", "c", "cc" * 32, {on_all}),
        ]
    )
    google = built["fanout"]["operators"][0]
    assert google["on_every_list"] == 1
    assert google["on_some_lists"] == 1
    assert google["on_one_list"] == 1
    assert google["distinct_lists"] == 3
    assert google["depths"][0] == {"lists": 3, "certificates": 1}
    assert built["fanout"]["containments"] == []


def test_same_list_pairs_stay_unique() -> None:
    certs = ["aa" * 32, "bb" * 32, "cc" * 32, "dd" * 32]
    built = matrix(
        [
            _log("Zed", "big", "11" * 32, set(certs)),
            _log("Zed", "mid", "22" * 32, set(certs[:3])),
            _log("Zed", "small", "33" * 32, set(certs[:2])),
            _log("Zed", "tiny", "44" * 32, set(certs[:1])),
        ]
    )
    pairs = built["fanout"]["group_pairs"]
    assert len(pairs) == 6
    assert len({(item["left"], item["right"]) for item in pairs}) == 6
    tiny = [item for item in pairs if item["right"] == "tiny"]
    assert len(tiny) == 3
    assert {item["only_right"] for item in tiny} == {0}


def test_two_logs_of_one_operator_count_as_one_operator() -> None:
    shared = "11" * 32
    alone = "22" * 32
    built = matrix(
        [
            _log("Google", "argon", "ab" * 32, {shared, alone}),
            _log("Google", "xenon", "cd" * 32, {shared}),
            _log("DigiCert", "wyvern", "ef" * 32, {shared}),
        ],
        {shared: "CN=Shared", alone: "CN=Alone"},
    )
    assert INDEPENDENT_OPERATORS == 2
    summary = built["summary"]
    assert summary["logs"] == 3
    assert summary["operators"] == 2
    assert summary["two_operators"] == 1
    assert summary["one_operator"] == 1
    alone_row = next(row for row in built["rows"] if row["sha256"] == alone)
    assert alone_row["operators"] == 1
    assert alone_row["by_operator"] == {"Google": 1}
    assert alone_row["subject"] == "CN=Alone"
    google = next(item for item in built["fanout"]["operators"] if item["name"] == "Google")
    assert google["certificates"] == 2
    assert google["on_every_list"] == 1
    assert google["on_some_lists"] == 0
    assert google["on_one_list"] == 1
    assert google["distinct_lists"] == 2
    assert google["only_this_operator"] == 1
    assert google["depths"] == [
        {"lists": 2, "certificates": 1},
        {"lists": 1, "certificates": 1},
    ]
    pair = built["fanout"]["pairs"][0]
    assert pair["left"] == "DigiCert"
    assert pair["right"] == "Google"
    assert pair["shared"] == 1
    assert pair["only_left"] == 0
    assert pair["only_right"] == 1
    assert pair["smaller"] == 1
    assert built["fanout"]["containments"] == [
        {"name": "DigiCert", "certificates": 1, "inside": ["Google"], "direct": ["Google"]}
    ]
    assert built["fanout"]["gaps"] == {
        "added": [
            {
                "inner": "DigiCert",
                "outer": "Google",
                "added": 1,
                "certificates": [{"sha256": alone, "subject": "CN=Alone"}],
            }
        ],
        "short": [],
        "apart": [],
        "near": [],
    }
    assert google["solo"]["certificates"] == [{"sha256": alone, "subject": "CN=Alone"}]
    assert built["fanout"]["within"]["added"] == [
        {
            "operator": "Google",
            "outer": ["argon"],
            "inner": ["xenon"],
            "added": 1,
            "certificates": [{"sha256": alone, "subject": "CN=Alone"}],
        }
    ]
    assert built["fanout"]["cohorts"]["named"] == [
        {
            "operators": ["DigiCert", "Google"],
            "certificates": 1,
            "named": [{"sha256": shared, "subject": "CN=Shared"}],
        }
    ]
    assert built["fanout"]["cohorts"]["counted"] == []
    by_slug = {item["slug"]: item["certificates"] for item in built["fanout"]["logs"]}
    assert by_slug["argon"] == 2
    assert by_slug["xenon"] == 1
    assert by_slug["wyvern"] == 1
    google_groups = [item for item in built["fanout"]["groups"] if item["operator"] == "Google"]
    assert {item["certificates"] for item in google_groups} == {1, 2}
    pair = next(item for item in built["fanout"]["group_pairs"] if item["operator"] == "Google")
    assert pair["shared"] == 1
    assert pair["only_right"] == 0
    assert pair["only_left_subject"] == "CN=Alone"


def test_load_root_view_reads_operator_and_base64_log_id(tmp_path: Path) -> None:
    sha = "ab" * 32
    url = "https://log.example/ct/v1/get-roots"
    slug = "argon"
    stem = "get-roots-" + hashlib.sha256(url.encode()).hexdigest()[:10]
    folder = tmp_path / slug / stem
    folder.mkdir(parents=True)
    (folder / f"{sha}.der").write_bytes(b"\x30")
    first = base64.b64encode(bytes(range(32))).decode("ascii")
    second = base64.b64encode(bytes(range(32, 64))).decode("ascii")
    index = tmp_path / "index.json"
    index.write_text(
        json.dumps(
            {
                "captures": [
                    {
                        "endpoint": "get-roots",
                        "http_status": 200,
                        "log_id": first,
                        "operator": "Google",
                        "slug": slug,
                        "url": url,
                        "description": "Argon",
                        "state": "usable",
                        "certificate_sha256": [sha],
                    },
                    {
                        "endpoint": "get-roots",
                        "http_status": 200,
                        "log_id": second,
                        "operator": "Google",
                        "slug": "xenon",
                        "url": "https://other.example/ct/v1/get-roots",
                        "certificate_sha256": [sha],
                    },
                ]
            }
        ),
        encoding="utf-8",
    )
    view = fill_subjects(load_root_view(index))
    summary = view["matrix"]["summary"]
    assert summary["logs"] == 2
    assert summary["operators"] == 1
    assert summary["one_operator"] == 1
    assert summary["two_operators"] == 0
    assert view["paths"][sha].is_file()
    assert view["listed"][bytes(range(32)).hex()] == frozenset({sha})
    assert view["subjects"][sha] == ""


def test_a_copied_list_names_its_next_operator_and_a_handful_of_certificates() -> None:
    core = "aa" * 32
    extra = "bb" * 32
    lone = "cc" * 32
    other = "ee" * 32
    fillers = [f"{index:02x}" * 32 for index in range(7)]
    built = matrix(
        [
            _log("Ann", "a", "11" * 32, {core}),
            _log("Bea", "b", "22" * 32, {core, extra}),
            _log("Cy", "c", "33" * 32, {core, extra, lone, *fillers}),
            _log("Fay", "f", "44" * 32, {core, extra, other}),
        ],
        {
            core: "CN=Core",
            extra: "CN=Extra",
            lone: "CN=Lone",
            other: "CN=Other",
        },
    )
    by_name = {item["name"]: item for item in built["fanout"]["containments"]}
    assert by_name["Ann"]["inside"] == ["Bea", "Cy", "Fay"]
    assert by_name["Ann"]["direct"] == ["Bea"]
    assert by_name["Bea"]["direct"] == ["Cy", "Fay"]
    gaps = built["fanout"]["gaps"]
    assert gaps["added"] == [
        {
            "inner": "Ann",
            "outer": "Bea",
            "added": 1,
            "certificates": [{"sha256": extra, "subject": "CN=Extra"}],
        },
        {
            "inner": "Bea",
            "outer": "Fay",
            "added": 1,
            "certificates": [{"sha256": other, "subject": "CN=Other"}],
        },
    ]
    assert gaps["short"] == [
        {
            "name": "Fay",
            "other": "Cy",
            "missing": 1,
            "other_extra": 8,
            "certificates": [{"sha256": other, "subject": "CN=Other"}],
        }
    ]
    assert gaps["apart"] == []


def test_two_overlapping_lists_name_a_handful_on_each_side() -> None:
    core = "aa" * 32
    one = "f1" * 32
    two_a = "f2" * 32
    two_b = "f3" * 32
    built = matrix(
        [
            _log("Dee", "d", "55" * 32, {core, one}),
            _log("Eve", "e", "66" * 32, {core, two_a, two_b}),
        ],
        {core: "CN=Core", one: "CN=One", two_a: "CN=Two A", two_b: "CN=Two B"},
    )
    gaps = built["fanout"]["gaps"]
    assert gaps["added"] == []
    assert gaps["short"] == []
    assert gaps["apart"] == [
        {
            "left": "Dee",
            "right": "Eve",
            "only_left": 1,
            "only_right": 2,
            "left_only": [{"sha256": one, "subject": "CN=One"}],
            "right_only": [
                {"sha256": two_a, "subject": "CN=Two A"},
                {"sha256": two_b, "subject": "CN=Two B"},
            ],
        }
    ]


def test_thirteen_shared_by_two_operators_names_the_organization() -> None:
    shas = [f"{index:02x}" * 32 for index in range(13)]
    subjects = {
        sha: f"CN=N{index},O=Acme\\, Inc.,C=US" if index < 9 else f"CN=N{index},O=Other,C=US"
        for index, sha in enumerate(shas)
    }
    built = matrix(
        [
            _log("Ann", "a", "11" * 32, set(shas)),
            _log("Bea", "b", "22" * 32, set(shas)),
        ],
        subjects,
    )
    counted = built["fanout"]["cohorts"]["counted"]
    assert counted[0]["operators"] == ["Ann", "Bea"]
    assert counted[0]["certificates"] == 13
    assert counted[0]["organizations"][0] == {"organization": "Acme, Inc.", "certificates": 9}
    assert built["fanout"]["cohorts"]["named"] == []


def test_a_short_side_of_a_long_pair_is_named_and_a_long_solo_set_is_not() -> None:
    core = "aa" * 32
    left_only = [f"{index:02x}" * 32 for index in range(8)]
    right_only = [f"{index:02x}" * 32 for index in range(20, 40)]
    built = matrix(
        [
            _log("Ann", "a", "11" * 32, {core, *left_only}),
            _log("Bea", "b", "22" * 32, {core, *right_only}),
        ],
        {sha: f"CN=Left {sha[:2]}" for sha in left_only} | {core: "CN=Core"},
    )
    near = built["fanout"]["gaps"]["near"]
    assert built["fanout"]["gaps"]["short"] == []
    assert len(near) == 1
    assert near[0]["name"] == "Ann"
    assert near[0]["other"] == "Bea"
    assert near[0]["missing"] == 8
    assert near[0]["other_extra"] == 20
    assert len(near[0]["certificates"]) == 8
    wide = [f"{index:02x}" * 32 for index in range(13)]
    small = wide[:2]
    solo = matrix(
        [
            _log("Cy", "wide", "33" * 32, set(wide)),
            _log("Cy", "narrow", "44" * 32, set(wide[2:])),
        ],
        {small[0]: "CN=One", small[1]: "CN=Two"},
    )
    cy = solo["fanout"]["operators"][0]
    assert cy["only_this_operator"] == 13
    assert cy["solo"]["certificates"] == []
    named = [pattern for pattern in cy["solo"]["patterns"] if pattern.get("named")]
    assert named == [
        {
            "certificates": 2,
            "logs": ["wide"],
            "named": [
                {"sha256": small[0], "subject": "CN=One"},
                {"sha256": small[1], "subject": "CN=Two"},
            ],
        }
    ]


def _log(operator: str, slug: str, log_id: str, certificates: set[str]) -> dict[str, object]:
    return {
        "operator": operator,
        "slug": slug,
        "description": slug,
        "state": "usable",
        "log_id": log_id,
        "certificates": frozenset(certificates),
    }
