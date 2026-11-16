"""`cl.leaf-corpus` (meta half): `certledger.leaf-shard-meta/1` states coverage and counts, never a finding."""

from __future__ import annotations

import json
import pathlib
from types import SimpleNamespace
from typing import Any

import pytest

from certledger import leafmeta

H = "ab" * 32
H2 = "cd" * 32


def good() -> dict[str, Any]:
    return {
        "schema": leafmeta.SCHEMA,
        "written_utc": "2026-11-15T12:00:00Z",
        "supersedes": None,
        "shard": {"sha256": H, "bytes": 1024, "name": "p384-000.bin", "format": "records"},
        "sources": {"sha256": H2, "bytes": 2048, "name": "p384-000.sources.jsonl"},
        "tool": {
            "name": "certledger",
            "version": "0.0.1",
            "command": "python tools/leaf_corpus.py ...",
        },
        "collected_at": {"first_utc": "2026-11-15T10:00:00Z", "last_utc": "2026-11-15T11:00:00Z"},
        "logs": [{"log_id": H, "url": "https://ct.example.test/log/"}],
        "segments": [
            {
                "log_id": H,
                "start": 0,
                "end": 10,
                "head": {"tree_size": 10, "root_hash": H2, "timestamp_ms": 1793970166342},
                "complete": True,
            }
        ],
        "window": {
            "not_before_from": "2025-01-01T00:00:00Z",
            "not_before_to": "2026-01-01T00:00:00Z",
        },
        "issuer": {"spki_sha256": H2, "authenticated": True},
        "curve_counts": {"P-384": 6, "P-256": 0},
        "unscreenable": {},
        "total_leaves": 9,
        "distinct_keys": 6,
        "ca_certificates": 1,
        "limits": ["only these logs and segments; unlogged issuance is invisible to CT"],
    }


def _without(doc: dict[str, Any], key: str) -> dict[str, Any]:
    return {k: v for k, v in doc.items() if k != key}


def _segment(doc: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {**doc, "segments": [{**doc["segments"][0], **changes}]}


def test_a_well_formed_meta_validates_and_renders_byte_stably() -> None:
    doc = good()
    assert leafmeta.validate(doc) == []
    text = leafmeta.render(doc)
    assert text == leafmeta.render(json.loads(text))


HOSTILE: list[tuple[str, Any, str]] = [
    ("not-object", lambda x: [x.d], "not an object"),
    ("wrong-schema", lambda x: {**x.d, "schema": "leaf-meta/1"}, "not 'certledger"),
    (
        "a-verdict-rides-along",
        lambda x: {**x.d, "no_weak_keys": True},
        "unknown key 'no_weak_keys'",
    ),
    ("bad-written", lambda x: {**x.d, "written_utc": "yesterday"}, "written_utc"),
    ("supersedes-a-name", lambda x: {**x.d, "supersedes": "old.meta.json"}, "supersedes"),
    (
        "shard-named-not-hashed",
        lambda x: {**x.d, "shard": {**x.d["shard"], "sha256": ""}},
        "hashes come before names",
    ),
    ("shard-format", lambda x: {**x.d, "shard": {**x.d["shard"], "format": "csv"}}, "shard.format"),
    ("no-sources", lambda x: _without(x.d, "sources"), "sources is not an object"),
    ("no-command", lambda x: {**x.d, "tool": {**x.d["tool"], "command": ""}}, "not evidence"),
    (
        "collected-after-written",
        lambda x: {
            **x.d,
            "collected_at": {**x.d["collected_at"], "last_utc": "2026-11-16T00:00:00Z"},
        },
        "after written_utc",
    ),
    ("no-logs", lambda x: {**x.d, "logs": []}, "name the logs"),
    ("log-twice", lambda x: {**x.d, "logs": x.d["logs"] * 2}, "listed twice"),
    ("no-segments", lambda x: {**x.d, "segments": []}, "checkable, not asserted"),
    ("segment-of-unlisted-log", lambda x: _segment(x.d, log_id=H2), "not one of the logs listed"),
    ("segment-past-head", lambda x: _segment(x.d, end=11), "past the head"),
    ("segment-backwards", lambda x: _segment(x.d, start=5, end=5), "0 <= start < end"),
    ("partial-claims-complete", lambda x: _segment(x.d, start=2), "says complete"),
    ("no-head", lambda x: _segment(x.d, head=None), "signed head"),
    (
        "overlap",
        lambda x: {
            **x.d,
            "segments": [
                {**x.d["segments"][0], "complete": False},
                {**x.d["segments"][0], "complete": False, "start": 5},
            ],
        },
        "overlaps",
    ),
    (
        "window-inverted",
        lambda x: {
            **x.d,
            "window": {
                "not_before_from": "2026-01-01T00:00:00Z",
                "not_before_to": "2025-01-01T00:00:00Z",
            },
        },
        "not before",
    ),
    ("issuer-unlabelled", lambda x: {**x.d, "issuer": {"spki_sha256": H2}}, "issuer.authenticated"),
    (
        "unknown-curve-name",
        lambda x: {**x.d, "curve_counts": {"P-384": 6, "secp256k1": 0}},
        "not one of",
    ),
    ("counts-disagree", lambda x: {**x.d, "distinct_keys": 7}, "exactly one class"),
    ("more-keys-than-leaves", lambda x: {**x.d, "total_leaves": 5}, "exceeds total_leaves"),
    (
        "unscreenable-in-records",
        lambda x: {**x.d, "curve_counts": {"P-384": 5}, "unscreenable": {"rsa": 1}},
        "go to PEM shards",
    ),
    ("bool-count", lambda x: {**x.d, "ca_certificates": True}, "ca_certificates"),
    ("no-limits", lambda x: _without(x.d, "limits"), "limits"),
]


@pytest.mark.parametrize(("case", "build", "fragment"), HOSTILE, ids=[item[0] for item in HOSTILE])
def test_each_malformed_or_overclaiming_meta_is_refused_without_raising(
    case: str, build: Any, fragment: str
) -> None:
    problems = leafmeta.validate(build(SimpleNamespace(d=good())))
    assert any(fragment in problem for problem in problems), (case, problems)


def test_a_pem_shard_of_unscreenable_keys_says_so_and_validates() -> None:
    doc = {
        **good(),
        "shard": {**good()["shard"], "format": "pem", "name": "unscreenable-000.pem"},
        "curve_counts": {},
        "unscreenable": {"P-521": 2, "rsa": 3, "compressed": 1},
        "distinct_keys": 6,
    }
    assert leafmeta.validate(doc) == []


def test_the_example_in_the_schema_document_validates() -> None:
    text = (pathlib.Path(__file__).parent.parent / "docs" / "leaf-shard-meta-1.md").read_text(
        encoding="utf-8"
    )
    example = text.split("```json\n", 1)[1].split("\n```", 1)[0]
    assert leafmeta.validate(json.loads(example)) == []
