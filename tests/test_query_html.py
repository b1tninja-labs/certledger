"""HTML pages for the loopback reader.

The documents are built in memory. Nothing here binds a socket.
"""

from __future__ import annotations

from certledger.queryhtml import render_html
from certledger.retention import default_policy
from certledger.rootlists import across_logs, matrix

_FORBIDDEN = ("absent", "not found", "not issued", "not in the log", "all certificates")


def test_home_looks_up_a_name_and_names_the_reader() -> None:
    page = render_html({"schema": "certledger.home/1"}, "/").decode("utf-8")
    assert '<form action="/find" method="get">' in page
    assert 'name="name"' in page
    assert ">Look up</button>" in page
    assert 'class="mark"' in page
    assert ">certledger</a>" in page
    folded = page.casefold()
    for phrase in _FORBIDDEN:
        assert phrase not in folded
    for href in (
        "/keys",
        "/wall",
        "/searches",
        "/cas",
        "/aggregates",
        "/admin",
        "/filter/subordinate-ca",
        "/filter/code-signing",
    ):
        assert f'href="{href}"' in page


def test_poor_issuance_and_cas_held_name_themselves() -> None:
    digest = "ab" * 32
    wall = render_html(
        {
            "schema": "certledger.wall/1",
            "rules": [
                {
                    "title": "Short keys",
                    "count": 1,
                    "groups": [{"issuer": "Example CA", "bit_length": 1024, "certificates": 1}],
                    "hits": [
                        {
                            "log_slug": "argon",
                            "leaf_index": 4,
                            "subject_spki_sha256": digest,
                        }
                    ],
                }
            ],
        },
        "/wall",
    ).decode("utf-8")
    roster = render_html(
        {
            "schema": "certledger.ca-roster/1",
            "issuer_files": 2,
            "logs": [{"slug": "argon", "issuer_files": 2}],
        },
        "/cas",
    ).decode("utf-8")
    assert "<title>Poor issuance</title>" in wall
    assert "<h1>Poor issuance</h1>" in wall
    assert 'href="/leaf/argon/4"' in wall
    assert f'href="/spki/{digest}"' in wall
    assert 'class="mono"' in wall
    assert "<title>Roots named by logs</title>" in roster
    assert "<h1>Roots named by logs</h1>" in roster
    assert "One log is not enough" in roster
    assert "two or more operators" in roster
    assert "chain certificates a log served beside a leaf" in roster
    assert "root program trust anchor is a different pile" in roster
    assert "Stored prefix only. One path." in roster
    assert 'href="/leaf/' not in roster
    assert 'href="/spki/' not in roster


def test_a_filter_page_names_each_certificate() -> None:
    page = render_html(
        {
            "schema": "certledger.query-answer/1",
            "grade": "observed",
            "hit_count": 1,
            "may_claim_absent": False,
            "query": {"kind": "filter", "value": "code-signing"},
            "hits": [
                {
                    "log_slug": "argon",
                    "leaf_index": 6,
                    "serial": "abc",
                    "subject_cn": "Rockstar Games, Inc.",
                    "issuer": "ab" * 32,
                    "names": [],
                }
            ],
        },
        "/filter/code-signing",
    ).decode("utf-8")
    assert "<h1>Code signing</h1>" in page
    assert 'class="cert" href="/leaf/argon/6"' in page
    assert ">Rockstar Games, Inc.</a>" in page
    assert 'href="/leaf/argon/6#pin">Follow</a>' in page
    assert ">abc</a>" not in page
    assert "abc" in page
    assert 'id="certificate-app" class="drawer" hidden' in page
    assert "argon leaf 6 argon leaf" not in page
    subordinate = render_html(
        {
            "schema": "certledger.query-answer/1",
            "grade": "observed",
            "hit_count": 1,
            "may_claim_absent": False,
            "query": {"kind": "filter", "value": "subordinate-ca"},
            "hits": [
                {
                    "log_slug": "argon",
                    "leaf_index": 4,
                    "serial": "def",
                    "subject_cn": "Example CA",
                    "issuer": "cd" * 32,
                    "names": ["ca.example"],
                }
            ],
        },
        "/filter/subordinate-ca",
    ).decode("utf-8")
    assert "<h1>Subordinate CAs</h1>" in subordinate
    assert 'class="cert" href="/leaf/argon/4"' in subordinate
    assert ">Example CA</a>" in subordinate
    assert "ca.example" not in subordinate


def test_key_reuse_names_a_subject_that_differs() -> None:
    page = render_html(
        {
            "schema": "certledger.key-reuse/1",
            "distinct_keys": 2,
            "reused_keys": 1,
            "reused_identities": 2,
            "different_names": 1,
            "same_certificate_in_several_logs": 0,
            "prefix_bytes": 8,
            "prefix_collisions": 0,
            "keys": [
                {
                    "prefix": "ab" * 8,
                    "subject_spki_sha256": "ab" * 32,
                    "identities": 2,
                    "unshared_names": 2,
                    "shared_names": 1,
                    "names": ["a.example", "b.example"],
                }
            ],
            "root_keys": [
                {
                    "subject_spki_sha256": "cd" * 32,
                    "certificates": [
                        {"sha256": "11" * 32, "subject": "CN=Apple Root CA"},
                        {"sha256": "22" * 32, "subject": "CN=Apple Root Certificate Authority"},
                    ],
                }
            ],
        },
        "/keys",
    ).decode("utf-8")
    assert "DNS name on one certificate" in page
    assert "a.example, b.example" in page
    assert "<h2>Same key, different subject</h2>" in page
    assert "CN=Apple Root CA" in page
    assert "CN=Apple Root Certificate Authority" in page
    for phrase in _FORBIDDEN:
        assert phrase not in page.casefold()


def test_a_demand_match_names_a_name_people_asked_for() -> None:
    page = render_html(
        {
            "schema": "certledger.admin/1",
            "policy": default_policy(),
            "decision": {
                "keep": "days",
                "keep_days": 90,
                "chosen": {"source": "demand", "value": "example.com"},
                "matches": [{"source": "demand", "value": "example.com", "keep": "days"}],
            },
        },
        "/admin",
    ).decode("utf-8")
    assert "Matched a name people asked for." in page
    assert 'name="include_sans" value="1" checked' in page


def test_the_root_matrix_compares_operators_and_opens_a_log() -> None:
    shared = "aa" * 32
    alone = "bb" * 32
    logs = [
        _captured("Google", "argon", "ab" * 32, {shared, alone}),
        _captured("Google", "xenon", "cd" * 32, {shared}),
        _captured("DigiCert", "wyvern", "ef" * 32, {shared}),
    ]
    built = matrix(logs, {shared: "CN=Shared", alone: "CN=Alone"})
    document = {
        "schema": "certledger.ca-roster/1",
        "issuer_files": 0,
        "logs": [],
        "root_matrix": built,
    }
    page = render_html(document, "/cas").decode("utf-8")
    one = render_html(document, "/cas?set=one-operator").decode("utf-8")
    google = render_html(document, "/cas?operator=Google").decode("utf-8")
    assert "CN=Shared" in page
    assert 'href="/cas?set=one-operator"' in page
    assert "<h2>Fan-out</h2>" in page
    assert 'class="split' not in page
    assert 'id="certificate-app" class="drawer" hidden' in page
    assert "DigiCert (1 certificate) is included in the lists of" in page
    assert "Google adds 1 certificate to DigiCert's list" in page
    assert "Google includes 1 certificate no other operator includes" in page
    assert "Google: argon includes every certificate in xenon and 1 more certificate" in page
    assert "DigiCert and Google include 1 certificate and no further operator includes them" in page
    assert f'href="/cas/cert/{alone}"' in page
    chain_core = "11" * 32
    chain_extra = "22" * 32
    chain_other = "33" * 32
    chain_fill = [f"{index:02x}" * 32 for index in range(7)]
    chain = matrix(
        [
            _captured("Ann", "a", "a1" * 32, {chain_core}),
            _captured("Bea", "b", "b1" * 32, {chain_core, chain_extra}),
            _captured("Cy", "c", "c1" * 32, {chain_core, chain_extra, *chain_fill}),
            _captured("Fay", "f", "f1" * 32, {chain_core, chain_extra, chain_other}),
        ],
        {chain_core: "CN=Core", chain_extra: "CN=Extra", chain_other: "CN=Other"},
    )
    nested = render_html(
        {
            "schema": "certledger.ca-roster/1",
            "issuer_files": 0,
            "logs": [],
            "root_matrix": chain,
        },
        "/cas",
    ).decode("utf-8")
    ann = next(line for line in nested.split("<li>") if line.startswith("Ann ("))
    assert "Bea" in ann
    assert "Cy" not in ann
    assert "Fay" not in ann
    assert "Bea adds 1 certificate to Ann's list" in nested
    assert ">Extra</a>" in nested
    assert "Fay is in Cy except" in nested
    assert "Cy's list has 7 further certificates." in nested
    for phrase in _FORBIDDEN:
        assert phrase not in nested.casefold()
    assert "1 of 1" in page
    assert 'href="/cas?left=DigiCert&amp;right=Google&amp;set=shared"' in page
    assert 'href="/cas?operator=Google&amp;set=every-list"' in page
    assert 'class="cert"' in page
    assert f'href="/cas/roots/{shared}#op-google"' in page
    assert "CN=Alone" in one
    listed = one.split("Each column is an operator", 1)[1]
    assert "CN=Alone" in listed
    assert "CN=Shared" not in listed
    assert ">argon<" in google
    assert ">yes<" in google
    assert ">no<" in google
    assert "<h2>Google lists</h2>" in google
    assert "<h2>Same lists</h2>" in google
    assert "argon includes every certificate in xenon" in google
    assert "CN=Alone" in google
    assert 'href="/cas?operator=Google&amp;log=argon"' in google
    xenon = render_html(document, "/cas?operator=Google&log=xenon").decode("utf-8")
    assert "CN=Shared" in xenon
    assert "CN=Alone" not in xenon
    omitted = render_html(document, "/cas?operator=Google&log=xenon&set=off-log").decode("utf-8")
    assert "CN=Alone" in omitted
    assert "CN=Shared" not in omitted
    middle = "cc" * 32
    spread = matrix(
        [
            _captured("Google", "a", "aa" * 32, {shared, middle, alone}),
            _captured("Google", "b", "bb" * 32, {shared, middle}),
            _captured("Google", "c", "dd" * 32, {shared}),
        ],
        {shared: "CN=Shared", middle: "CN=Middle", alone: "CN=Alone"},
    )
    roster = {
        "schema": "certledger.ca-roster/1",
        "issuer_files": 0,
        "logs": [],
        "root_matrix": spread,
    }
    spread_page = render_html(roster, "/cas").decode("utf-8")
    some = render_html(roster, "/cas?operator=Google&set=some-lists").decode("utf-8")
    two = render_html(roster, "/cas?operator=Google&set=depth&depth=2").decode("utf-8")
    assert 'href="/cas?operator=Google&amp;set=pattern&amp;pattern=a%2Cb"' in spread_page
    some_rows = _matrix_rows(some)
    two_rows = _matrix_rows(two)
    assert "CN=Middle" in some_rows
    assert "CN=Shared" not in some_rows
    assert "CN=Alone" not in some_rows
    assert "CN=Middle" in two_rows
    assert "CN=Shared" not in two_rows
    assert "CN=Alone" not in two_rows
    assert "this captured list does not include the certificate" in google
    for rendered in (page, one, google, spread_page, some, two):
        folded = rendered.casefold()
        for phrase in _FORBIDDEN:
            assert phrase not in folded
    detail = across_logs(alone, logs)
    assert detail is not None
    detail["subject"] = "CN=Alone"
    opened = render_html(detail, f"/cas/roots/{alone}").decode("utf-8")
    assert "<h1>CN=Alone</h1>" in opened
    assert 'id="op-google"' in opened
    assert "does not include this certificate" in opened
    assert "captured lists are not on this machine" not in opened
    for phrase in _FORBIDDEN:
        assert phrase not in opened.casefold()


def _matrix_rows(page: str) -> str:
    start = page.find('<table class="matrix">')
    end = page.find("</table>", start)
    return page[start:end]


def _captured(operator: str, slug: str, log_id: str, certificates: set[str]) -> dict[str, object]:
    return {
        "operator": operator,
        "slug": slug,
        "description": slug,
        "state": "usable",
        "log_id": log_id,
        "certificates": frozenset(certificates),
    }
