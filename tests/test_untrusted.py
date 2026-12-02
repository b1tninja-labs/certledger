"""A chain-ending certificate is counted across get-roots lists.

A subordinate stays off the list. A log with no capture is not judged.
One log's list does not decide the certificate.
"""

from __future__ import annotations

import base64

from certledger.catree import tree_from_catalog
from certledger.queryhtml import render_html
from certledger.rootlists import chain_end_counts
from certledger.untrusted import findings, listed_from_captures, untrusted_sha256s

_LOG = "ab" * 32
_OTHER = "cd" * 32
_ROOT = "11" * 32
_SUB = "22" * 32
_SHA_ROOT = "a1" * 32
_SHA_SUB = "b2" * 32
_SHA_ODD = "c3" * 32


def _ca(spki: str, sha: str, issuers: list[str], log_id: str = _LOG) -> dict[str, object]:
    return {
        "spki_sha256": spki,
        "sha256": sha,
        "issuers": [{"spki_sha256": parent, "kind": "chain-asserted"} for parent in issuers],
        "sightings": [{"log_id": log_id, "index": 1, "where": "chain"}],
    }


def _catalog(*cas: dict[str, object]) -> dict[str, object]:
    return {
        "schema": "certledger.ca-catalog/1",
        "logs": [{"log_id": _LOG, "url": "https://ct.example.test/log/"}],
        "cas": list(cas),
    }


def test_a_chain_ending_certificate_missing_from_get_roots_is_an_untrusted_root() -> None:
    catalog = _catalog(_ca(_ROOT, _SHA_ODD, []), _ca(_SUB, _SHA_SUB, [_ROOT]))
    listed = {_LOG: frozenset({_SHA_ROOT})}
    rows = findings(catalog, listed)
    assert rows == [
        {
            "kind": "untrusted-root",
            "sha256": _SHA_ODD,
            "spki_sha256": _ROOT,
            "log_id": _LOG,
            "also_listed_by": 0,
        }
    ]
    assert untrusted_sha256s(catalog, listed) == frozenset({_SHA_ODD})


def test_a_listed_root_and_a_subordinate_are_not_untrusted_roots() -> None:
    catalog = _catalog(_ca(_ROOT, _SHA_ROOT, []), _ca(_SUB, _SHA_SUB, [_ROOT]))
    listed = {_LOG: frozenset({_SHA_ROOT})}
    assert findings(catalog, listed) == []
    assert untrusted_sha256s(catalog, listed) == frozenset()


def test_a_log_with_no_capture_is_not_judged() -> None:
    catalog = _catalog(_ca(_ROOT, _SHA_ODD, []))
    assert untrusted_sha256s(catalog, {}) is None
    assert findings(catalog, {_OTHER: frozenset({_SHA_ROOT})}) == []


def test_another_logs_list_is_counted_and_does_not_clear_this_log() -> None:
    catalog = _catalog(_ca(_ROOT, _SHA_ODD, []))
    listed = {_LOG: frozenset({_SHA_ROOT}), _OTHER: frozenset({_SHA_ODD})}
    rows = findings(catalog, listed)
    assert rows[0]["also_listed_by"] == 1
    assert rows[0]["sha256"] == _SHA_ODD


def test_the_tree_counts_lists_and_one_log_is_not_enough() -> None:
    catalog = _catalog(_ca(_ROOT, _SHA_ODD, []), _ca(_SUB, _SHA_SUB, [_ROOT]))
    listed = {_LOG: frozenset({_SHA_ODD}), _OTHER: frozenset({_SHA_ODD, _SHA_ROOT})}
    counts = chain_end_counts(catalog, listed)
    assert counts == {_SHA_ODD: 2}
    tree = tree_from_catalog(catalog, root_logs=counts)
    assert tree["may_claim_absent"] is False
    assert tree["root_lists"]["corroborated"] == 1
    assert tree["root_lists"]["one_log"] == 0
    assert tree["roots"][0]["root_logs"] == [{"sha256": _SHA_ODD, "logs": 2}]
    page = render_html(tree, "/cas/tree").decode("utf-8")
    assert "2 logs" in page
    assert "One log is not enough." in page
    assert "possible spam" not in page
    folded = page.casefold()
    for phrase in ("absent", "not found", "not issued", "not in the log", "all certificates"):
        assert phrase not in folded


def test_a_parsed_get_roots_capture_is_the_list_and_a_failure_is_not() -> None:
    captures = [
        {
            "endpoint": "get-roots",
            "http_status": 200,
            "error": None,
            "log_id": _LOG,
            "certificate_sha256": [_SHA_ROOT],
        },
        {
            "endpoint": "get-roots",
            "http_status": 404,
            "error": "HTTP 404",
            "log_id": _OTHER,
            "certificate_sha256": [],
        },
        {
            "endpoint": "get-anchors",
            "http_status": 200,
            "error": None,
            "log_id": _LOG,
            "certificate_sha256": [_SHA_ODD],
        },
    ]
    assert listed_from_captures(captures) == {_LOG: frozenset({_SHA_ROOT})}
    encoded = base64.b64encode(bytes.fromhex(_LOG)).decode("ascii")
    captures[0]["log_id"] = encoded
    assert listed_from_captures(captures) == {_LOG: frozenset({_SHA_ROOT})}
