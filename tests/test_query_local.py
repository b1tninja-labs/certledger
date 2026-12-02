"""`cl.query-local`: a loopback reader over the stored index. It does not fetch.

The shard, the cursor and the index are under `tmp_path`. Nothing here reads
`CERTLEDGER_DATA`. `http.client` does not consult `HTTPS_PROXY`.
"""

from __future__ import annotations

import http.client
import importlib.util
import json
import struct
from pathlib import Path
from typing import Any

import pytest
from conftest import make_ca, make_leaf
from test_attribution import _der, x509_entry

from certledger.errors import CertLedgerError
from certledger.queryanswer import (
    answer_identity,
    answer_issuer,
    answer_logs,
    answer_name,
    answer_serial,
    answer_subject,
    validate,
)
from certledger.querycover import coverage_from_cursors
from certledger.queryindex import build_index
from certledger.queryschema import connect
from certledger.queryserve import listening

_HOST = "indexed.example"
_ORIGIN = "https://ct.example.test/2026h1"
_LOG_ID = bytes(range(32))


def test_loopback_returns_the_indexed_identity_and_refuses_another_address(
    tmp_path: Path,
) -> None:
    slug = tmp_path / "example-log"
    _write_slug(slug)
    index_path = tmp_path / "index.sqlite"
    counts = build_index([slug], index_path)
    assert counts["leaves"] == 1
    coverage = coverage_from_cursors([slug])
    assert coverage["state"] == "partial"
    assert coverage["may_claim_absent"] is False

    connection = connect(index_path)
    try:
        row = connection.execute(
            "SELECT identity, issuer, subject_spki, serial FROM leaves"
        ).fetchone()
        assert row is not None
        identity = _blob(row["identity"])
        issuer = _blob(row["issuer"])
        subject = _blob(row["subject_spki"])
        serial = row["serial"]
        assert isinstance(serial, str)
        assert serial != ""
        missing = bytes.fromhex("ab" * 32)
        assert missing != identity
        expected_hit = answer_identity(connection, identity, coverage)
        expected_missing = answer_identity(connection, missing, coverage)
        expected_issuer = answer_issuer(connection, issuer, coverage)
        expected_subject = answer_subject(connection, subject, coverage)
        expected_serial = answer_serial(connection, serial, coverage)
        expected_unchanged = answer_serial(connection, "%41", coverage)
        expected_name = answer_name(connection, _HOST, coverage)
        expected_logs = answer_logs(coverage)
        expected_refused = answer_serial(connection, "", coverage)
    finally:
        connection.close()

    with (
        pytest.raises(CertLedgerError, match=r"10\.0\.0\.1"),
        listening(index_path, coverage, host="10.0.0.1"),
    ):
        raise AssertionError("a non-loopback address was bound")

    with listening(index_path, coverage, host="127.0.0.1", port=0) as (bound_host, port):
        assert bound_host == "127.0.0.1"
        assert port != 0
        status, document = _get(port, f"/entry/{identity.hex()}/logs")
        assert status == 200
        assert document["grade"] == "observed"
        assert document["may_claim_absent"] is False
        assert document["hits"][0]["identity"] == identity.hex()
        assert validate(document) == []
        assert document == expected_hit

        status, document = _get(port, f"/entry/{identity.hex()}/logs?ignored=1")
        assert status == 200
        assert document == expected_hit

        status, document = _get(port, f"/entry/{missing.hex()}/logs")
        assert status == 200
        assert document["grade"] == "none-seen-partial"
        assert document["may_claim_absent"] is False
        assert validate(document) == []
        assert document == expected_missing

        status, document = _get(port, "/nope")
        assert status == 400
        assert document["grade"] == "refused"
        assert validate(document) == []
        assert document == expected_refused

        status, document = _get(port, "/logs?unused=1")
        assert status == 200
        assert document == expected_logs

        status, document = _get(port, f"/ca/{issuer.hex()}/issued")
        assert status == 200
        assert document == expected_issuer

        status, document = _get(port, f"/spki/{subject.hex()}")
        assert status == 200
        assert document == expected_subject

        status, document = _get(port, f"/serial/{serial}")
        assert status == 200
        assert document == expected_serial

        status, document = _get(port, "/serial/%41")
        assert status == 400
        assert document == expected_unchanged

        status, document = _get(port, f"/name/{_HOST}")
        assert status == 200
        assert document["grade"] == "observed"
        assert document["query"]["value"] == _HOST
        assert validate(document) == []
        assert document == expected_name

        status, document = _get(port, "/name/indexed%2Eexample")
        assert status == 200
        assert document == expected_name

        status, document = _get(port, "/name/a/b")
        assert status == 400
        assert document == expected_refused

        status, document = _get(port, "/name/a%2Fb")
        assert status == 400
        assert document == expected_refused

        status, document = _get(port, "/logs", method="POST")
        assert status == 400
        assert document == expected_refused


def test_the_cli_refuses_a_non_loopback_host_before_the_data_root(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    module = _cli()

    def refuse(*_args: object, **_kwargs: object) -> Path:
        raise AssertionError("data_root must not be used when the host is refused")

    monkeypatch.setattr(module, "data_root", refuse)
    code = module.main(["--host", "10.0.0.1"])
    assert code == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "10.0.0.1" in captured.err
    assert "127.0.0.1" in captured.err


def _get(port: int, path: str, method: str = "GET") -> tuple[int, dict[str, Any]]:
    """One request on the loopback reader, and the JSON object it returned."""
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request(method, path)
        response = client.getresponse()
        body = response.read()
        status = response.status
        content_type = response.getheader("Content-Type")
    finally:
        client.close()
    assert content_type == "application/json"
    assert body.endswith(b"\n")
    parsed = json.loads(body.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed


def _write_slug(directory: Path) -> None:
    """One CLE1 leaf and a cursor whose `next_index` makes coverage partial.

    `stored_through` has to be above zero. An empty cursor would grade a miss
    `not-in-stored-prefix` instead of `none-seen-partial`.
    """
    directory.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema": "certledger.preserve-cursor/1",
        "log_id": _LOG_ID.hex(),
        "origin": _ORIGIN,
        "monitoring_url": "https://tiles.example.test/2026h1",
        "transport_verified": True,
        "next_index": 1,
        "head": {"tree_size": 2},
    }
    (directory / "cursor.json").write_text(json.dumps(payload), encoding="utf-8")
    ca_key, ca = make_ca()
    _leaf_key, leaf = make_leaf(ca_key, ca, _HOST)
    leaf_input, extra = x509_entry(_der(leaf), [_der(ca)])
    frame = b"CLE1" + struct.pack(">QII", 0, len(leaf_input), len(extra)) + leaf_input + extra
    (directory / "shard-000000.cle1").write_bytes(frame)


def _blob(value: object) -> bytes:
    assert isinstance(value, bytes)
    assert len(value) == 32
    return value


def _cli() -> Any:
    path = Path(__file__).resolve().parents[1] / "tools" / "query_serve.py"
    spec = importlib.util.spec_from_file_location("query_serve_cli", path)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module
