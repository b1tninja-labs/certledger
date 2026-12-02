"""Asked-for names spend the retention budget. A miss stays on the list."""

from __future__ import annotations

import http.client
import json
from pathlib import Path
from typing import Any

from certledger.queryschema import connect
from certledger.queryserve import listening
from certledger.retention import decide, default_policy
from certledger.searchdemand import (
    KEEP_DAYS,
    MIN_REQUESTS,
    budget_names,
    record,
    rescan,
    summarize,
)

_COVERAGE = {"schema": "certledger.query-cover/1", "may_claim_absent": False}


def test_three_misses_enter_the_budget_and_a_rescan_keeps_a_later_leaf(tmp_path: Path) -> None:
    path = tmp_path / "search-demand.json"
    for _ in range(MIN_REQUESTS - 1):
        record(path, "Example.COM", hit_count=0)
    assert budget_names(path) == ()
    record(path, "example.com.", hit_count=0)
    assert budget_names(path) == ("example.com",)
    record(path, "not a name", hit_count=0)
    document = summarize(path)
    assert document["may_claim_absent"] is False
    assert document["names"][0]["name"] == "example.com"
    assert document["names"][0]["requests"] == MIN_REQUESTS
    assert document["names"][0]["misses"] == MIN_REQUESTS

    index = tmp_path / "index.sqlite"
    connection = connect(index)
    try:
        pending = rescan(connection, path)
        assert pending["pending"][0]["name"] == "example.com"
        assert pending["kept"] == []
        connection.execute(
            "INSERT INTO names (name, log_slug, leaf_index) VALUES ('example.com', 'tiger', 7)"
        )
        connection.commit()
        found = rescan(connection, path)
    finally:
        connection.close()
    assert found["kept"] == [
        {
            "name": "example.com",
            "requests": MIN_REQUESTS,
            "leaves": [{"log_slug": "tiger", "leaf_index": 7}],
            "truncated": False,
        }
    ]
    assert found["may_claim_absent"] is False

    policy = default_policy()
    kept = decide(policy, dns_names=["example.com"], demand_names=budget_names(path))
    assert kept["chosen"] == {"source": "demand", "value": "example.com"}
    assert kept["keep"] == "days"
    assert kept["keep_days"] == KEEP_DAYS
    plain = decide(policy, dns_names=["example.com"])
    assert plain["chosen"]["source"] == "class"


def test_the_reader_counts_a_name_search(tmp_path: Path) -> None:
    index = tmp_path / "index.sqlite"
    connect(index).close()
    retention = tmp_path / "retention.json"
    with listening(index, _COVERAGE, retention_path=retention) as (_host, port):
        status, _body = _get(port, "/name/example.com")
        listed, page = _get(port, "/searches")
    assert status == 200
    assert listed == 200
    assert page["schema"] == "certledger.search-demand/1"
    assert page["names"][0]["name"] == "example.com"
    assert page["names"][0]["misses"] == 1
    assert (tmp_path / "search-demand.json").is_file()


def _get(port: int, path: str) -> tuple[int, dict[str, Any]]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        payload = response.read()
        status = response.status
    finally:
        client.close()
    parsed = json.loads(payload.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed
