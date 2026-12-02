"""`cl.ops-status`: operator controls and the public index status on the loopback reader.

The status file is under `tmp_path`. Nothing here reads `CERTLEDGER_DATA`, fetches
a log, or deletes a stored certificate. `http.client` does not consult `HTTPS_PROXY`.
"""

from __future__ import annotations

import http.client
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

import pytest

from certledger.opsstatus import (
    AGGREGATE_SCHEMA as STATUS_AGGREGATE,
)
from certledger.opsstatus import (
    INDEX_SCHEMA,
    PAUSE_SENTENCE,
    SCHEMA,
    OpsStatusRejected,
    configured_status_path,
    controls_from_body,
    index_document,
    load_controls,
    refused,
    save_controls,
    status_document,
)
from certledger.queryrollup import AGGREGATE_SCHEMA
from certledger.queryschema import forbidden_strings
from certledger.queryserve import listening

_ROOT = Path(__file__).resolve().parents[1]
_INDEX_LINE = (
    "This is the stored prefix on one path and does not say a certificate is missing from a log."
)
_EVERY_LOG = (
    "Every log is incomplete, this is one stored prefix, and a pause does not stop a crawl."
)


def test_save_and_load_round_trip_and_a_bad_slug_leaves_the_file(tmp_path: Path) -> None:
    path = tmp_path / "ops-status.json"
    assert load_controls(path) == {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "note": "",
        "logs": [],
    }
    assert not path.exists()

    stored = save_controls(
        path,
        {
            "note": "hold the line",
            "counts": {"leaves": 4},
            "logs": [
                {
                    "slug": "xenon",
                    "paused": False,
                    "note": "watch",
                    "stored_through": 3,
                    "complete": True,
                },
                {"slug": "argon", "paused": True, "note": "", "kind": "entries"},
            ],
        },
    )
    assert stored == {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "note": "hold the line",
        "logs": [
            {"slug": "argon", "paused": True, "note": ""},
            {"slug": "xenon", "paused": False, "note": "watch"},
        ],
    }
    assert load_controls(path) == stored
    assert json.loads(path.read_text(encoding="utf-8")) == stored
    for row in stored["logs"]:
        assert set(row) == {"slug", "paused", "note"}

    parsed = controls_from_body(
        b"note=hold+the+line&log.argon.paused=1&log.argon.note=&log.xenon.note=",
        "application/x-www-form-urlencoded; charset=UTF-8",
    )
    assert parsed["note"] == "hold the line"
    assert parsed["logs"] == [{"slug": "argon", "paused": True, "note": ""}]
    with pytest.raises(OpsStatusRejected):
        controls_from_body(b'{"note": "x"}', "application/json")

    long_path = tmp_path / "long.json"
    note = "n" * 256
    assert save_controls(long_path, {"note": note, "logs": []})["note"] == note
    with pytest.raises(OpsStatusRejected):
        save_controls(long_path, {"note": "n" * 257, "logs": []})
    assert load_controls(long_path)["note"] == note

    before = path.read_bytes()
    with pytest.raises(OpsStatusRejected) as caught:
        save_controls(
            path, {"note": "hold", "logs": [{"slug": "Nope", "paused": True, "note": ""}]}
        )
    assert "slug is not a preserve directory name" in caught.value.errors
    assert path.read_bytes() == before
    assert not path.with_suffix(".json.tmp").exists()

    with pytest.raises(OpsStatusRejected):
        save_controls(path, {"note": "bad\nnote", "logs": []})
    assert path.read_bytes() == before
    with pytest.raises(OpsStatusRejected):
        save_controls(path, {"note": "the certificate is absent", "logs": []})
    assert path.read_bytes() == before
    with pytest.raises(OpsStatusRejected) as flagged:
        save_controls(path, {"note": "x", "may_claim_absent": True, "logs": []})
    assert "the flag stays false" in flagged.value.errors
    assert path.read_bytes() == before
    refusal = refused(["the certificate is absent"])
    assert refusal["grade"] == "refused"
    assert refusal["may_claim_absent"] is False
    assert forbidden_strings(refusal) == []

    missing = tmp_path / "fresh.json"
    with pytest.raises(OpsStatusRejected):
        save_controls(missing, {"logs": [{"slug": "../x", "paused": True, "note": ""}]})
    assert not missing.exists()


def test_status_path_follows_an_explicit_retention_file() -> None:
    assert configured_status_path(None, None) is None
    retention = Path("store") / "retention.json"
    assert configured_status_path(None, retention) == Path("store") / "ops-status.json"
    custom = Path("custom.json")
    assert configured_status_path(custom, retention) == custom


def test_a_pause_does_not_appear_on_the_public_document(tmp_path: Path) -> None:
    controls = save_controls(
        tmp_path / "ops-status.json",
        {
            "note": "hold",
            "logs": [
                {"slug": "argon", "paused": True, "note": "later"},
                {"slug": "other-log", "paused": True, "note": "only here"},
            ],
        },
    )
    served = status_document(controls, _coverage(), None)
    public = index_document(_coverage(), None)
    argon = next(row for row in served["logs"] if row["slug"] == "argon")
    assert argon["paused"] is True
    assert argon["note"] == "later"
    assert argon["complete"] is False
    extra = next(row for row in served["logs"] if row["slug"] == "other-log")
    assert extra == {
        "slug": "other-log",
        "kind": "unknown",
        "stored_through": 0,
        "tree_size": None,
        "complete": False,
        "paused": True,
        "note": "only here",
    }
    assert served["limits"] == [PAUSE_SENTENCE]
    assert served["may_claim_absent"] is False
    assert "paused" not in json.dumps(public)
    assert "other-log" not in json.dumps(public)
    assert "hold" not in json.dumps(public)
    assert "later" not in json.dumps(public)
    text = (_ROOT / "docs" / "ops-status-1.md").read_text(encoding="utf-8")
    assert PAUSE_SENTENCE in text
    assert "certledger.ops-status/1" in text
    assert "certledger.index-status/1" in text
    assert "/admin/status" in text
    assert "/status" in text


def test_the_public_document_stays_incomplete() -> None:
    public = index_document(_coverage(), None)
    assert public["schema"] == INDEX_SCHEMA
    assert public["may_claim_absent"] is False
    assert public["state"] == "partial"
    assert public["counts"] == {"leaves": 0, "grade": "unbuilt"}
    assert [row["slug"] for row in public["logs"]] == ["argon", "boron", "xenon"]
    for row in public["logs"]:
        assert row["complete"] is False
        assert set(row) == {"slug", "kind", "stored_through", "tree_size", "complete"}
    boron = next(row for row in public["logs"] if row["slug"] == "boron")
    assert boron["stored_through"] == 8
    assert boron["tree_size"] == 8
    assert index_document(None, None)["state"] == "unbuilt"
    assert forbidden_strings(public) == []
    assert forbidden_strings(status_document(None, _coverage(), None)) == []


def test_the_admin_page_saves_a_pause_and_refuses_another_origin(tmp_path: Path) -> None:
    path = tmp_path / "ops-status.json"
    index = tmp_path / "index.sqlite"
    blob = tmp_path / "stored.bin"
    blob.write_bytes(b"\x30\x82keep")
    coverage = _coverage()
    body = _form("argon", paused=True, note="hold", log_note="later")
    with listening(index, coverage, status_path=path) as (_host, port):
        status, document = _get(port, "/admin/status")
        assert status == 200
        assert document["schema"] == SCHEMA
        assert document["may_claim_absent"] is False
        assert document["limits"] == [PAUSE_SENTENCE]
        argon = next(row for row in document["logs"] if row["slug"] == "argon")
        assert argon["paused"] is False
        assert argon["complete"] is False
        page = _get_html(port, "/admin/status")
        assert "<h1>Index status</h1>" in page
        assert 'action="/admin/status"' in page
        assert PAUSE_SENTENCE in page
        assert _EVERY_LOG in page
        retention = _get_html(port, "/admin")
        assert 'action="/admin"' in retention
        assert 'href="/admin/status"' in retention
        assert "What to keep" in retention

        status, refused_doc = _post(port, body, origin="http://evil.example")
        assert status == 400
        assert refused_doc["grade"] == "refused"
        assert refused_doc["may_claim_absent"] is False
        assert not path.is_file()

        status, saved = _post(port, body, origin=f"http://127.0.0.1:{port}")
        assert status == 200
        saved_argon = next(row for row in saved["logs"] if row["slug"] == "argon")
        assert saved_argon["paused"] is True
        assert saved_argon["note"] == "later"
        assert saved_argon["complete"] is False
        assert saved["note"] == "hold"
        assert path.is_file()
        assert blob.read_bytes() == b"\x30\x82keep"

        status, public = _get(port, "/status")
        assert status == 200
        assert public["schema"] == INDEX_SCHEMA
        assert public["may_claim_absent"] is False
        assert public["logs"]
        assert all(row["complete"] is False for row in public["logs"])
        assert "paused" not in json.dumps(public)

    with listening(index, coverage) as (_host, port):
        status, rendered = _get(port, "/admin/status")
        assert status == 200
        assert rendered["logs"]
        status, missing = _post(port, body, origin=None)
        assert status == 400
        assert missing["grade"] == "refused"
        assert "no status file is configured" in missing["errors"]


def test_aggregate_counts_show_on_status(tmp_path: Path) -> None:
    assert STATUS_AGGREGATE == AGGREGATE_SCHEMA
    index = tmp_path / "index.sqlite"
    aggregates = {
        "schema": AGGREGATE_SCHEMA,
        "leaves": 12,
        "grade": "observed",
        "may_claim_absent": False,
        "by_issuer_role": {"rows": [{"role": "intermediate", "issuers": 2, "leaves": 12}]},
        "by_tld": {
            "distinct": 25,
            "truncated": False,
            "rows": [{"tld": f"t{index}", "leaves": 30 - index} for index in range(25)],
        },
    }
    with listening(index, _coverage(), aggregates=aggregates) as (_host, port):
        status, document = _get(port, "/status")
        assert status == 200
        assert document["counts"]["leaves"] == 12
        assert document["counts"]["grade"] == "observed"
        assert document["counts"]["by_issuer_role"]["rows"][0]["role"] == "intermediate"
        labels = document["counts"]["by_tld"]
        assert len(labels) == 20
        assert labels[0] == {"tld": "t0", "leaves": 30}
        assert labels[-1]["leaves"] == 11
        assert document["counts"]["tld_truncated"] is True
        page = _get_html(port, "/status")
        assert "<title>Index status</title>" in page
        assert "12 leaves" in page
        assert "Grade observed" in page
        assert "intermediate" in page
        assert "t0" in page
        assert "t20" not in page
        assert "Further labels are not listed." in page
        assert _INDEX_LINE in page
        admin_status, admin = _get(port, "/admin/status")
        assert admin_status == 200
        assert admin["counts"]["leaves"] == 12
        assert admin["counts"]["grade"] == "observed"
        assert "by_tld" not in admin["counts"]


def test_pages_omit_forbidden_phrases(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    with listening(index, _coverage(), status_path=tmp_path / "ops-status.json") as (_host, port):
        for path in ("/", "/status", "/admin/status", "/admin"):
            assert forbidden_strings(_get_html(port, path)) == []
        home = _get_html(port, "/")
        assert 'href="/status"' in home
        assert 'href="/admin/status"' in home
        assert home.index('href="/aggregates"') < home.index('href="/status"')


def _coverage() -> dict[str, Any]:
    return {
        "schema": "certledger.query-cover/1",
        "state": "partial",
        "may_claim_absent": True,
        "logs": [
            {
                "log_slug": "argon",
                "kind": "entries",
                "stored_through": 4,
                "tree_size": 9,
                "complete": True,
            },
            {
                "log_slug": "boron",
                "kind": "entries",
                "stored_through": 8,
                "tree_size": 8,
                "complete": True,
            },
            {
                "log_slug": "xenon",
                "kind": "tiles",
                "stored_through": 1,
                "tree_size": None,
                "complete": False,
            },
        ],
    }


def _form(slug: str, *, paused: bool, note: str = "", log_note: str = "") -> bytes:
    fields = [("note", note), (f"log.{slug}.note", log_note)]
    if paused:
        fields.append((f"log.{slug}.paused", "1"))
    return "&".join(
        quote(key, safe="") + "=" + quote(value, safe="") for key, value in fields
    ).encode("ascii")


def _get(port: int, path: str) -> tuple[int, dict[str, Any]]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        body = response.read()
        status = response.status
    finally:
        client.close()
    parsed = json.loads(body.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed


def _get_html(port: int, path: str) -> str:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path, headers={"Accept": "text/html"})
        response = client.getresponse()
        body = response.read()
        assert response.status == 200
        content_type = response.getheader("Content-Type")
    finally:
        client.close()
    assert content_type is not None
    assert content_type.startswith("text/html")
    return body.decode("utf-8")


def _post(port: int, body: bytes, *, origin: str | None) -> tuple[int, dict[str, Any]]:
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    if origin is not None:
        headers["Origin"] = origin
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("POST", "/admin/status", body=body, headers=headers)
        response = client.getresponse()
        payload = response.read()
        status = response.status
    finally:
        client.close()
    parsed = json.loads(payload.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed
