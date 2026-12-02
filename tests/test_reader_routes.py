"""Loopback routes for a name query, the claim wall, and the issuer roster."""

from __future__ import annotations

import http.client
import importlib
import json
from pathlib import Path
from typing import Any

from certledger.queryschema import connect, forbidden_strings
from certledger.queryserve import listening

_COVERAGE = {"schema": "certledger.query-cover/1", "may_claim_absent": False}
_WALL_UNBUILT = {
    "schema": "certledger.wall/1",
    "may_claim_absent": False,
    "limits": ["stored prefix only", "single path"],
    "rules": [],
    "note": "the wall is not built yet",
}
_EMPTY_ROSTER = {
    "schema": "certledger.ca-roster/1",
    "may_claim_absent": False,
    "limits": ["stored prefix only", "single path"],
    "issuer_files": 0,
    "logs": [],
}


def test_find_wall_and_cas_on_the_loopback_reader(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    connect(index).close()
    retention = tmp_path / "retention.json"
    with listening(index, _COVERAGE, retention_path=retention) as (_host, port):
        status, found = _get(port, "/find?name=example.com")
        assert status == 200
        assert found["schema"] == "certledger.query-answer/1"
        query = found["query"]
        assert isinstance(query, dict)
        assert query["kind"] == "name"
        assert query["value"] == "example.com"
        assert forbidden_strings(found) == []

        encoded, decoded = _get(port, "/find?name=example%2Ecom")
        assert encoded == 200
        decoded_query = decoded["query"]
        assert isinstance(decoded_query, dict)
        assert decoded_query["value"] == "example.com"

        listed, page = _get(port, "/searches")
        assert listed == 200
        assert page["schema"] == "certledger.search-demand/1"
        names = page["names"]
        assert isinstance(names, list)
        assert names[0]["name"] == "example.com"
        assert names[0]["requests"] == 2

        missing, refused = _get(port, "/find")
        bad, bad_body = _get(port, "/no-such")
        assert missing == 400
        assert bad == 400
        assert refused == bad_body

        posted, posted_body = _get(port, "/find?name=other.example", method="POST")
        assert posted == 400
        assert posted_body == bad_body
        again, page = _get(port, "/searches")
        assert again == 200
        names = page["names"]
        assert isinstance(names, list)
        assert len(names) == 1
        assert names[0]["requests"] == 2

        wall_status, wall = _get(port, "/wall")
        assert wall_status == 200
        assert wall["schema"] == "certledger.wall/1"
        assert wall["may_claim_absent"] is False
        assert forbidden_strings(wall) == []
        if not _imports("certledger.wall"):
            assert wall == _WALL_UNBUILT

        cas_status, cas = _get(port, "/cas")
        assert cas_status == 200
        assert cas["schema"] == "certledger.ca-roster/1"
        assert cas["may_claim_absent"] is False
        assert cas["issuer_files"] == 0
        assert cas["logs"] == []
        assert set(cas) <= set(_EMPTY_ROSTER) | {"root_agreement"}
        assert forbidden_strings(cas) == []

        keys_status, keys = _get(port, "/keys")
        assert keys_status == 200
        assert keys["schema"] == "certledger.key-reuse/1"
        name_status, named = _get(port, "/name/example.com")
        assert name_status == 200
        named_query = named["query"]
        assert isinstance(named_query, dict)
        assert named_query["value"] == "example.com"
        admin_status, admin = _get(port, "/admin")
        assert admin_status == 200
        assert admin["schema"] == "certledger.retention/1"
        searches_status, _searches = _get(port, "/searches")
        assert searches_status == 200


def test_cas_counts_issuer_files_in_the_preserve_directory(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    connect(index).close()
    entries = tmp_path / "entries"
    issuers = entries / "alpha" / "issuers"
    issuers.mkdir(parents=True)
    (issuers / f"{'ab' * 32}.der").write_bytes(b"\x30")
    with listening(index, _COVERAGE, entries=entries) as (_host, port):
        status, cas = _get(port, "/cas")
    assert status == 200
    assert cas["schema"] == "certledger.ca-roster/1"
    assert cas["may_claim_absent"] is False
    if _imports("certledger.issuerfiles"):
        assert cas["issuer_files"] == 1
        assert cas["logs"] == [{"slug": "alpha", "issuer_files": 1}]
    else:
        assert cas == _EMPTY_ROSTER


def _imports(module_name: str) -> bool:
    """True when `module_name` imports. A missing module is false."""
    try:
        importlib.import_module(module_name)
    except ImportError:
        return False
    return True


def _get(port: int, path: str, method: str = "GET") -> tuple[int, dict[str, Any]]:
    """One loopback request and the JSON object it returned."""
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request(method, path)
        response = client.getresponse()
        payload = response.read()
        status = response.status
        content_type = response.getheader("Content-Type")
    finally:
        client.close()
    assert content_type == "application/json"
    parsed = json.loads(payload.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed
