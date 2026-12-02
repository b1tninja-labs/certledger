"""`cl.ca-tree`: the stored CA catalog as a forest on the loopback reader.

Nothing here fetches a log. `may_claim_absent` stays false. A chain edge is a
label from the catalog, not a trust decision.
"""

from __future__ import annotations

import http.client
import json
from base64 import b64decode, b64encode
from pathlib import Path
from typing import Any

from certledger.catree import certificate_der, tree_from_catalog
from certledger.queryhtml import render_html
from certledger.queryschema import forbidden_strings
from certledger.queryserve import listening

_COVERAGE = {"schema": "certledger.query-cover/1", "may_claim_absent": False}
_FORBIDDEN = ("absent", "not found", "not issued", "not in the log", "all certificates")
_PARENT = "11" * 32
_CHILD = "22" * 32
_OUTSIDE = "ee" * 32
_SHA_A = "a1" * 32
_SHA_B = "b2" * 32
_SHA_C = "c3" * 32


def test_a_signed_edge_nests_the_child_under_the_parent() -> None:
    tree = tree_from_catalog(
        _catalog(
            [
                _ca(_PARENT, _SHA_A, []),
                _ca(_PARENT, _SHA_B, []),
                _ca(_CHILD, _SHA_C, [(_PARENT, "signed")]),
            ]
        )
    )
    assert tree["schema"] == "certledger.ca-tree/1"
    assert tree["grade"] == "built"
    assert tree["may_claim_absent"] is False
    assert [node["spki_sha256"] for node in tree["roots"]] == [_PARENT]
    parent = tree["roots"][0]
    assert parent["certificates"] == sorted([_SHA_A, _SHA_B])
    assert parent["parent_outside"] is False
    assert parent["cycle"] is False
    assert len(parent["children"]) == 1
    edge = parent["children"][0]
    assert edge["kind"] == "signed"
    child = edge["node"]
    assert child["spki_sha256"] == _CHILD
    assert child["certificates"] == [_SHA_C]
    assert child["children"] == []


def test_a_chain_asserted_edge_is_labelled_chain_asserted() -> None:
    tree = tree_from_catalog(
        _catalog(
            [
                _ca(_PARENT, _SHA_A, []),
                _ca(_CHILD, _SHA_C, [(_PARENT, "chain-asserted")]),
            ]
        )
    )
    edge = tree["roots"][0]["children"][0]
    assert edge["kind"] == "chain-asserted"
    assert edge["node"]["spki_sha256"] == _CHILD
    assert "signed" not in json.dumps(tree)
    page = render_html(tree, "/cas/tree").decode("utf-8")
    assert '<span class="edge">chain-asserted</span>' in page
    assert "signed" not in page.casefold()


def test_a_parent_outside_the_catalog_stays_on_the_child() -> None:
    alone = tree_from_catalog(_catalog([_ca(_CHILD, _SHA_C, [(_OUTSIDE, "chain-asserted")])]))
    assert alone["may_claim_absent"] is False
    assert [node["spki_sha256"] for node in alone["roots"]] == [_CHILD]
    child = alone["roots"][0]
    assert child["parent_outside"] is True
    assert child["outside_parents"] == [{"spki_sha256": _OUTSIDE, "kind": "chain-asserted"}]
    assert all(node["spki_sha256"] != _OUTSIDE for node in _walk(alone["roots"]))

    nested = tree_from_catalog(
        _catalog(
            [
                _ca(_PARENT, _SHA_A, []),
                _ca(_CHILD, _SHA_C, [(_PARENT, "signed"), (_OUTSIDE, "chain-asserted")]),
            ]
        )
    )
    held = nested["roots"][0]["children"][0]["node"]
    assert held["spki_sha256"] == _CHILD
    assert held["parent_outside"] is True
    assert held["outside_parents"] == [{"spki_sha256": _OUTSIDE, "kind": "chain-asserted"}]
    assert all(node["spki_sha256"] != _OUTSIDE for node in _walk(nested["roots"]))

    page = render_html(alone, "/cas/tree").decode("utf-8")
    assert f'title="{_OUTSIDE}"' in page
    assert "outside this tree" in page
    assert f'<span class="mono" title="{_OUTSIDE}">' not in page


def test_a_cycle_does_not_recurse_forever() -> None:
    left = "ab" * 32
    right = "cd" * 32
    tree = tree_from_catalog(
        _catalog(
            [
                _ca(left, _SHA_A, [(right, "signed")]),
                _ca(right, _SHA_B, [(left, "signed")]),
            ]
        )
    )
    dumped = json.dumps(tree)
    assert dumped.count(left) < 8
    assert dumped.count(right) < 8
    assert any(node.get("cycle") is True for node in _walk(tree["roots"]))
    assert tree["may_claim_absent"] is False

    self_spki = "ef" * 32
    looped = tree_from_catalog(_catalog([_ca(self_spki, _SHA_C, [(self_spki, "signed")])]))
    assert json.dumps(looped).count(self_spki) < 8
    assert any(node.get("cycle") is True for node in _walk(looped["roots"]))


def test_may_claim_absent_is_false() -> None:
    tree = tree_from_catalog(_catalog([_ca(_PARENT, _SHA_A, [])]))
    assert tree["schema"] == "certledger.ca-tree/1"
    assert tree["grade"] == "built"
    assert tree["may_claim_absent"] is False
    assert tree["roots"][0]["spki_sha256"] == _PARENT
    assert forbidden_strings(tree) == []
    assert "the tree is the stored chains only" in tree["limits"]

    unbuilt = tree_from_catalog({"schema": "certledger.ca-catalog/2", "cas": []})
    assert unbuilt["schema"] == "certledger.ca-tree/1"
    assert unbuilt["grade"] == "unbuilt"
    assert unbuilt["roots"] == []
    assert unbuilt["may_claim_absent"] is False
    assert "the tree is the stored chains only" in unbuilt["limits"]
    assert forbidden_strings(unbuilt) == []
    assert tree_from_catalog(None)["grade"] == "unbuilt"
    assert tree_from_catalog({"cas": []})["roots"] == []


def test_the_html_page_nests_the_child_and_omits_forbidden_phrases(tmp_path: Path) -> None:
    home = render_html({"schema": "certledger.home/1"}, "/").decode("utf-8")
    roster = render_html(
        {"schema": "certledger.ca-roster/1", "issuer_files": 0, "logs": []},
        "/cas",
    ).decode("utf-8")
    assert 'href="/cas/tree"' in home
    assert 'href="/cas/tree"' in roster

    catalog = tmp_path / "catalog.json"
    catalog.write_text(
        json.dumps(
            _catalog(
                [
                    _ca(_PARENT, _SHA_A, []),
                    _ca(_CHILD, _SHA_C, [(_PARENT, "signed")]),
                ]
            )
        ),
        encoding="utf-8",
    )
    index = tmp_path / "index.sqlite"
    with listening(index, _COVERAGE, catalog_path=catalog) as (_host, port):
        status, document = _get(port, "/cas/tree")
        assert status == 200
        assert document["schema"] == "certledger.ca-tree/1"
        assert document["may_claim_absent"] is False
        assert forbidden_strings(document) == []
        assert document["roots"][0]["children"][0]["node"]["spki_sha256"] == _CHILD
        cas_status, cas = _get(port, "/cas")
        assert cas_status == 200
        assert cas["schema"] == "certledger.ca-roster/1"
        page = _get_html(port, "/cas/tree")
    parent_at = page.index(f'title="{_PARENT}"')
    child_at = page.index(f'title="{_CHILD}"')
    assert parent_at < page.index("<ul", parent_at) < child_at
    assert '<span class="edge">signed</span>' in page[parent_at:child_at]
    assert f'href="/cas/cert/{_SHA_A}"' in page
    assert 'id="tree-app"' in page
    assert "A root here is a CA whose issuer was not in the stored chains." in page
    folded = page.casefold()
    for phrase in _FORBIDDEN:
        assert phrase not in folded

    hostile = render_html(
        {
            "schema": "certledger.ca-tree/1",
            "grade": "built",
            "may_claim_absent": False,
            "limits": ["the tree is the stored chains only"],
            "roots": [
                {
                    "spki_sha256": "<script>",
                    "certificates": [],
                    "parent_outside": False,
                    "outside_parents": [],
                    "cycle": False,
                    "children": [],
                }
            ],
        },
        "/cas/tree",
    ).decode("utf-8")
    assert "<script>" not in hostile
    assert "&lt;script&gt;" in hostile

    with listening(index, _COVERAGE) as (_host, port):
        status, document = _get(port, "/cas/tree")
        assert status == 200
        assert document["grade"] == "unbuilt"
        assert document["roots"] == []
        assert document["may_claim_absent"] is False
        bare = _get_html(port, "/cas/tree")
    assert "the tree is the stored chains only" in bare
    for phrase in _FORBIDDEN:
        assert phrase not in bare.casefold()


def test_a_certificate_link_returns_the_stored_bytes(tmp_path: Path) -> None:
    payload = b"\x30\x03\x01\x01\xff"
    row = _ca(_PARENT, _SHA_A, [])
    row["der_b64"] = b64encode(payload).decode("ascii")
    catalog = tmp_path / "catalog.json"
    catalog.write_text(json.dumps(_catalog([row])), encoding="utf-8")
    assert certificate_der(json.loads(catalog.read_text(encoding="utf-8")), _SHA_A) == payload
    index = tmp_path / "index.sqlite"
    with listening(index, _COVERAGE, catalog_path=catalog) as (_host, port):
        status, body, content_type = _get_bytes(port, f"/cas/cert/{_SHA_A}")
        missing, _, _ = _get_bytes(port, f"/cas/cert/{_SHA_C}")
    assert status == 200
    assert content_type == "application/pkix-cert"
    assert body == payload
    assert missing == 404
    assert b64decode(row["der_b64"]) == payload


def _get_bytes(port: int, path: str) -> tuple[int, bytes, str]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("GET", path)
        response = client.getresponse()
        body = response.read()
        status = response.status
        content_type = response.getheader("Content-Type", "")
    finally:
        client.close()
    return status, body, content_type.split(";", 1)[0]


def _catalog(cas: list[dict[str, Any]]) -> dict[str, Any]:
    return {"schema": "certledger.ca-catalog/1", "cas": cas}


def _ca(spki: str, sha: str, issuers: list[tuple[str, str]]) -> dict[str, Any]:
    return {
        "spki_sha256": spki,
        "sha256": sha,
        "issuers": [{"spki_sha256": parent, "kind": kind} for parent, kind in issuers],
    }


def _walk(nodes: object) -> list[dict[str, Any]]:
    found: list[dict[str, Any]] = []
    if not isinstance(nodes, list):
        return found
    for node in nodes:
        if not isinstance(node, dict):
            continue
        found.append(node)
        children = node.get("children")
        if not isinstance(children, list):
            continue
        for edge in children:
            if isinstance(edge, dict):
                found.extend(_walk([edge.get("node")]))
    return found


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
