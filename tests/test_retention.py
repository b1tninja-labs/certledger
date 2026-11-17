"""`cl.retention-admin`: the loopback page that edits what the local store keeps.

The policy file is under `tmp_path`. Nothing here reads `CERTLEDGER_DATA` or
deletes a stored certificate. `http.client` does not consult `HTTPS_PROXY`.
"""

from __future__ import annotations

import http.client
import json
from pathlib import Path
from typing import Any
from urllib.parse import quote

from certledger.queryserve import listening
from certledger.retention import (
    decide,
    decision_from_fields,
    default_policy,
    domain_matches,
    form_rows,
    form_to_policy,
    parse_policy,
)

_COVERAGE = {"schema": "certledger.query-cover/1", "may_claim_absent": False}


def test_the_strongest_rule_wins_and_a_pointer_does_not_weaken_a_class() -> None:
    policy = default_policy()
    names = [row["name"] for row in policy["domains"]]
    assert "pypi.org" in names
    assert "files.pythonhosted.org" in names
    assert "github.com" in names

    kept = decide(policy, dns_names=["pypi.org"])
    assert kept["keep"] == "body"
    assert kept["chosen"] == {"source": "domain", "value": "pypi.org"}
    assert kept["may_claim_absent"] is False

    floor = decide(policy, dns_names=["example.com"])
    assert floor["keep"] == "index"
    assert floor["chosen"] == {"source": "class", "value": "other"}

    weakened = default_policy()
    weakened["domains"] = [
        *weakened["domains"],
        {"name": "example.com", "keep": "index", "keep_days": None, "sample_percent": None},
    ]
    signing = decide(weakened, dns_names=["Example.COM"], code_signing=True)
    assert signing["keep"] == "body"
    assert signing["chosen"] == {"source": "class", "value": "code-signing"}

    raw = default_policy()
    raw["domains"] = [
        {"name": "*.example.test", "keep": "days", "keep_days": 10, "sample_percent": None},
        {"name": "example.test", "keep": "days", "keep_days": 10, "sample_percent": None},
    ]
    raw["ekus"] = [
        {"purpose": "timeStamping", "keep": "days", "keep_days": 10, "sample_percent": None},
        {"purpose": "OCSPSigning", "keep": "days", "keep_days": 50, "sample_percent": None},
    ]
    parsed, errors = parse_policy(raw)
    assert errors == []
    assert parsed is not None
    assert domain_matches("*.example.test", "www.example.test")
    assert not domain_matches("*.example.test", "example.test")
    assert not domain_matches("*.example.test", "a.b.example.test")
    longer = decide(parsed, dns_names=["www.example.test"], ekus=["1.3.6.1.5.5.7.3.9"])
    assert longer["keep"] == "days"
    assert longer["keep_days"] == 50
    assert longer["chosen"] == {"source": "eku", "value": "OCSPSigning"}
    parent = decide(parsed, dns_names=["example.test"])
    assert parent["keep_days"] == 10
    assert parent["chosen"]["source"] == "domain"


def test_include_sans_matches_a_subject_alternative_name_when_the_option_is_on() -> None:
    policy = default_policy()
    assert policy["include_sans"] is True
    kept = decide(policy, subject_names=["other.example"], sans=["pypi.org"])
    assert kept["keep"] == "body"
    assert kept["chosen"] == {"source": "domain", "value": "pypi.org"}

    off = default_policy()
    off["include_sans"] = False
    floor = decide(off, subject_names=["other.example"], sans=["pypi.org"])
    assert floor["keep"] == "index"
    assert floor["chosen"] == {"source": "class", "value": "other"}
    subject = decide(off, subject_names=["pypi.org"], sans=["other.example"])
    assert subject["keep"] == "body"
    assert subject["chosen"] == {"source": "domain", "value": "pypi.org"}
    always = decide(off, dns_names=["pypi.org"])
    assert always["chosen"] == {"source": "domain", "value": "pypi.org"}

    older = default_policy()
    del older["include_sans"]
    parsed, errors = parse_policy(older)
    assert errors == []
    assert parsed is not None
    assert parsed["include_sans"] is True
    rejected, problems = parse_policy({**default_policy(), "include_sans": 1})
    assert rejected is None
    assert "include_sans is true or false" in problems

    listed = decision_from_fields(
        policy, {"name": ["other.example"], "san": ["other.example, pypi.org"]}
    )
    assert listed["chosen"] == {"source": "domain", "value": "pypi.org"}
    spaced = decision_from_fields(policy, {"san": ["other.example pypi.org"]})
    assert spaced["chosen"] == {"source": "domain", "value": "pypi.org"}
    bad = decision_from_fields(policy, {"san": ["example..com"]})
    assert bad["grade"] == "refused"
    mixed = decision_from_fields(policy, {"san": ["pypi.org, example..com"]})
    assert mixed["grade"] == "refused"

    draft, draft_errors = form_to_policy({"include_sans": ["1"]})
    assert draft_errors
    assert draft["include_sans"] is True
    bare, bare_errors = form_to_policy({})
    assert bare_errors
    assert bare["include_sans"] is False


def test_the_admin_page_saves_a_policy_and_refuses_another_site(tmp_path: Path) -> None:
    path = tmp_path / "retention.json"
    index = tmp_path / "index.sqlite"
    with listening(index, _COVERAGE, retention_path=path) as (_host, port):
        status, document = _get(port, "/admin")
        assert status == 200
        assert document["schema"] == "certledger.retention/1"
        assert document["may_claim_absent"] is False
        assert document["include_sans"] is True
        assert document["classes"]["subordinate-ca"]["keep"] == "body"
        assert document["classes"]["other"]["keep"] == "index"
        assert not path.is_file()

        page = _get_html(port, "/admin")
        assert "Retention" in page
        assert "pypi.org" in page
        assert "Save" in page
        assert 'action="/admin"' in page
        assert 'name="include_sans" value="1" checked' in page
        assert "Subject Alternative Names" in page
        assert 'name="san"' in page
        assert "Subject alternative names count when that option is checked." in page

        body = _form(default_policy(), other="days", extra_domain="example.org")
        status, refused = _post(port, body, origin="http://evil.example")
        assert status == 400
        assert refused["grade"] == "refused"
        assert not path.is_file()

        status, saved = _post(port, body, origin=f"http://127.0.0.1:{port}")
        assert status == 200
        assert saved["classes"]["other"] == {
            "keep": "days",
            "keep_days": 45,
            "sample_percent": None,
        }
        assert any(
            row["name"] == "example.org" and row["keep"] == "body" for row in saved["domains"]
        )
        assert any(row["name"] == "pypi.org" for row in saved["domains"])
        assert saved["include_sans"] is True
        assert path.is_file()
        on_disk = json.loads(path.read_text(encoding="utf-8"))
        assert on_disk["classes"]["other"]["keep_days"] == 45
        assert on_disk["include_sans"] is True

        status, checked = _get(port, "/admin/check?name=pypi.org")
        assert status == 200
        assert checked["keep"] == "body"
        assert checked["chosen"] == {"source": "domain", "value": "pypi.org"}

        status, san_hit = _get(port, "/admin/check?name=other.example&san=pypi.org")
        assert status == 200
        assert san_hit["keep"] == "body"
        assert san_hit["chosen"] == {"source": "domain", "value": "pypi.org"}

        status, floor = _get(port, "/admin/check?name=example.net")
        assert status == 200
        assert floor["keep"] == "days"
        assert floor["keep_days"] == 45
        assert floor["chosen"] == {"source": "class", "value": "other"}

        status, signing = _get(port, "/admin/check?name=example.net&code-signing=1")
        assert status == 200
        assert signing["keep"] == "body"
        assert signing["chosen"] == {"source": "class", "value": "code-signing"}

        status, bad = _get(port, "/admin/check?name=not%20a%20name")
        assert status == 400
        assert bad["grade"] == "refused"

        status, other = _post_path(port, "/logs", body)
        assert status == 400
        assert other["grade"] == "refused"

    path.write_text("[]", encoding="utf-8")
    with listening(index, _COVERAGE, retention_path=path) as (_host, port):
        status, broken = _get(port, "/admin")
        assert status == 400
        assert broken["grade"] == "refused"

    with listening(index, _COVERAGE) as (_host, port):
        status, missing = _post(port, body, origin=None)
        assert status == 400
        assert missing["grade"] == "refused"


def _form(policy: dict[str, Any], *, other: str, extra_domain: str) -> bytes:
    rows = form_rows(policy)
    fields: list[tuple[str, str]] = []
    for row in rows["classes"]:
        keep = other if row["id"] == "other" else str(row["keep"])
        fields.append((f"class.{row['id']}.keep", keep))
        fields.append((f"class.{row['id']}.keep_days", "45" if keep == "days" else ""))
        fields.append((f"class.{row['id']}.sample_percent", ""))
    for row in rows["ekus"]:
        fields.append((f"eku.{row['index']}.purpose", str(row["purpose"])))
        fields.append((f"eku.{row['index']}.keep", str(row["keep"])))
        fields.append((f"eku.{row['index']}.keep_days", _text(row["keep_days"])))
        fields.append((f"eku.{row['index']}.sample_percent", _text(row["sample_percent"])))
    placed = False
    for row in rows["domains"]:
        name = str(row["name"])
        keep = str(row["keep"])
        if name == "" and not placed:
            name = extra_domain
            keep = "body"
            placed = True
        fields.append((f"domain.{row['index']}.name", name))
        fields.append((f"domain.{row['index']}.keep", keep))
        fields.append((f"domain.{row['index']}.keep_days", _text(row["keep_days"])))
        fields.append((f"domain.{row['index']}.sample_percent", _text(row["sample_percent"])))
    assert placed
    fields.append(("include_sans", "1"))
    return "&".join(
        quote(key, safe="") + "=" + quote(value, safe="") for key, value in fields
    ).encode("ascii")


def _text(value: object) -> str:
    return "" if value is None else str(value)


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
    return _post_path(port, "/admin", body, headers)


def _post_path(
    port: int,
    path: str,
    body: bytes,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any]]:
    client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        client.request("POST", path, body=body, headers=headers or {})
        response = client.getresponse()
        payload = response.read()
        status = response.status
    finally:
        client.close()
    parsed = json.loads(payload.decode("ascii"))
    assert isinstance(parsed, dict)
    return status, parsed
