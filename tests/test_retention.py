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

import pytest

from certledger.queryhtml import render_html
from certledger.queryserve import listening
from certledger.retention import (
    RetentionRejected,
    add_pin,
    decide,
    decision_from_fields,
    default_policy,
    domain_matches,
    form_rows,
    form_to_policy,
    load_policy,
    parse_policy,
    pin_from_fields,
    save_policy,
)

_COVERAGE = {"schema": "certledger.query-cover/1", "may_claim_absent": False}


def test_the_strongest_rule_wins_and_a_pointer_does_not_weaken_a_class() -> None:
    policy = default_policy()
    names = [row["name"] for row in policy["domains"]]
    assert names[0] == "example.org"
    assert "www.kernel.org" in names
    assert "kernel.org" in names
    assert "*.kernel.org" in names
    assert "deb.debian.org" in names
    assert "pypi.org" in names
    assert "files.pythonhosted.org" in names
    assert "github.com" in names

    kept = decide(policy, dns_names=["pypi.org"])
    assert kept["keep"] == "body"
    assert kept["chosen"] == {"source": "domain", "value": "pypi.org"}
    assert kept["may_claim_absent"] is False

    parent = decide(policy, dns_names=["kernel.org"])
    assert parent["keep"] == "body"
    assert parent["chosen"] == {"source": "domain", "value": "kernel.org"}
    sibling = decide(policy, dns_names=["ftp.kernel.org"])
    assert sibling["keep"] == "body"
    assert sibling["chosen"] == {"source": "domain", "value": "*.kernel.org"}
    deeper = decide(policy, dns_names=["a.b.kernel.org"])
    assert deeper["chosen"] == {"source": "class", "value": "other"}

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


def test_an_unreadable_entry_is_a_sample_and_a_watch_still_wins() -> None:
    policy = default_policy()
    sampled = decide(policy, opaque=True)
    assert sampled["keep"] == "sample"
    assert sampled["keep_days"] == 90
    assert sampled["sample_percent"] == 10
    assert sampled["chosen"] == {"source": "class", "value": "opaque"}
    kept = decide(policy, opaque=True, dns_names=["pypi.org"])
    assert kept["keep"] == "body"
    assert kept["chosen"]["source"] == "domain"
    ca = decide(policy, opaque=True, subordinate_ca=True)
    assert ca["keep"] == "body"
    assert ca["chosen"] == {"source": "class", "value": "subordinate-ca"}

    older = default_policy()
    del older["classes"]["opaque"]
    del older["opaque_budget_gib"]
    parsed, errors = parse_policy(older)
    assert errors == []
    assert parsed is not None
    assert parsed["classes"]["opaque"]["sample_percent"] == 10
    assert parsed["opaque_budget_gib"] == 4
    refused, problems = parse_policy({**default_policy(), "opaque_budget_gib": 0})
    assert refused is None
    assert problems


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
        assert document["classes"]["opaque"] == {
            "keep": "sample",
            "keep_days": 90,
            "sample_percent": 10,
        }
        assert document["opaque_budget_gib"] == 4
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
        assert "Unreadable entry" in page
        assert 'name="opaque_budget_gib"' in page

        body = _form(default_policy(), other="days", extra_domain="added.example.net")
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
        assert saved["domains"][0]["name"] == "example.org"
        assert any(
            row["name"] == "added.example.net" and row["keep"] == "body" for row in saved["domains"]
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
        days = "45" if keep == "days" and row["id"] == "other" else _text(row["keep_days"])
        fields.append((f"class.{row['id']}.keep_days", days))
        fields.append(
            (
                f"class.{row['id']}.sample_percent",
                "" if keep != "sample" else _text(row["sample_percent"]),
            )
        )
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
    for row in rows["issuers"]:
        fields.append((f"issuer.{row['index']}.spki", str(row["spki"])))
        fields.append((f"issuer.{row['index']}.keep", str(row["keep"])))
        fields.append((f"issuer.{row['index']}.keep_days", _text(row["keep_days"])))
        fields.append((f"issuer.{row['index']}.sample_percent", _text(row["sample_percent"])))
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


def test_default_ca_classes_stay_body_and_an_issuer_watch_does_not_weaken_them() -> None:
    policy = default_policy()
    assert policy["classes"]["subordinate-ca"]["keep"] == "body"
    assert policy["classes"]["self-issued-ca"]["keep"] == "body"
    assert policy["classes"]["subordinate-ca"]["keep_days"] is None
    assert policy["classes"]["self-issued-ca"]["keep_days"] is None
    assert policy["issuers"] == []
    held = decide(policy, subordinate_ca=True)
    assert held["keep"] == "body"
    assert held["keep_days"] is None
    assert decide(policy, self_issued_ca=True)["keep"] == "body"

    spki = "ab" * 32
    watched = default_policy()
    watched["issuers"] = [{"spki": spki, "keep": "body", "keep_days": None, "sample_percent": None}]
    parsed, errors = parse_policy(watched)
    assert errors == []
    assert parsed is not None
    kept = decide(parsed, issuer_spki=spki)
    assert kept["keep"] == "body"
    assert kept["keep_days"] is None
    assert kept["chosen"] == {"source": "issuer", "value": spki}
    assert kept["may_claim_absent"] is False
    other = decide(parsed, issuer_spki="cd" * 32)
    assert other["keep"] == "index"
    assert other["chosen"] == {"source": "class", "value": "other"}
    checked = decision_from_fields(parsed, {"issuer": [spki]})
    assert checked["chosen"] == {"source": "issuer", "value": spki}
    refused = decision_from_fields(parsed, {"issuer": ["ZZ"]})
    assert refused["grade"] == "refused"

    weakened = default_policy()
    weakened["issuers"] = [
        {"spki": spki, "keep": "index", "keep_days": None, "sample_percent": None}
    ]
    parsed, errors = parse_policy(weakened)
    assert errors == []
    assert parsed is not None
    ca = decide(parsed, issuer_spki=spki, subordinate_ca=True)
    assert ca["keep"] == "body"
    assert ca["keep_days"] is None
    assert ca["chosen"] == {"source": "class", "value": "subordinate-ca"}

    page = render_html(
        {"schema": "certledger.admin/1", "policy": default_policy(), "errors": [], "saved": False},
        "/admin",
    ).decode("utf-8")
    assert "Subordinate CAs and self-issued CAs are kept as bytes with no day limit." in page
    assert 'name="issuer.0.spki"' in page
    assert 'name="issuer"' in page

    fields: dict[str, list[str]] = {"include_sans": ["1"]}
    for class_id, rule in policy["classes"].items():
        fields[f"class.{class_id}.keep"] = [str(rule["keep"])]
        fields[f"class.{class_id}.keep_days"] = [_text(rule["keep_days"])]
        fields[f"class.{class_id}.sample_percent"] = [_text(rule["sample_percent"])]
    fields["issuer.0.spki"] = [spki]
    fields["issuer.0.keep"] = ["body"]
    fields["issuer.0.keep_days"] = [""]
    fields["issuer.0.sample_percent"] = [""]
    saved, form_errors = form_to_policy(fields)
    assert form_errors == []
    assert saved["issuers"] == [
        {"spki": spki, "keep": "body", "keep_days": None, "sample_percent": None}
    ]
    assert saved["classes"]["self-issued-ca"]["keep"] == "body"
    fields["issuer.1.spki"] = [spki]
    fields["issuer.1.keep"] = ["index"]
    _duplicate, duplicate_errors = form_to_policy(fields)
    assert "duplicate issuer" in duplicate_errors


def test_a_pin_follows_the_attributes_that_were_checked() -> None:
    policy = default_policy()
    assert policy["pins"] == []
    key = "ab" * 32
    identity = "cd" * 32
    pin, errors = pin_from_fields(
        {
            "label": ["Rockstar Games, Inc."],
            "take": ["subject_cn", "descendants", "names"],
            "subject_cn": ["Rockstar Games, Inc."],
            "descendants": [key],
            "name": ["games.example"],
            "identity": [identity],
        }
    )
    assert errors == []
    assert pin is not None
    assert pin["identity"] is None
    assert pin["subject_cn"] == "Rockstar Games, Inc."
    assert pin["descendants"] == key
    assert pin["names"] == ["games.example"]
    saved, pin_errors = add_pin(policy, pin)
    assert pin_errors == []
    assert saved is not None
    followed = decide(
        saved,
        subject_cn="Rockstar Games, Inc.",
        issuer_spki="11" * 32,
        subordinate_ca=False,
    )
    assert followed["chosen"] == {"source": "pin", "value": "Rockstar Games, Inc."}
    assert followed["keep"] == "body"
    child = decide(saved, issuer_spki=key, subject_cn="Other")
    assert child["chosen"]["source"] == "pin"
    named = decide(saved, dns_names=["games.example"])
    assert named["chosen"]["source"] == "pin"
    other = decide(saved, identity=identity, subject_cn="Other", issuer_spki="22" * 32)
    assert other["chosen"]["source"] != "pin"
    weakened = dict(saved)
    weakened["pins"] = [{**pin, "keep": "index", "keep_days": None, "sample_percent": None}]
    held = decide(weakened, subject_cn="Rockstar Games, Inc.", subordinate_ca=True)
    assert held["keep"] == "body"
    assert held["chosen"]["source"] == "class"
    empty, empty_errors = pin_from_fields({"label": ["Alone"], "take": []})
    assert empty is None
    assert empty_errors == ["choose an attribute to follow"]


def test_a_file_without_pins_loads_and_a_post_saves_one(tmp_path: Path) -> None:
    path = tmp_path / "retention.json"
    index = tmp_path / "index.sqlite"
    original = default_policy()
    del original["pins"]
    path.write_text(json.dumps(original), encoding="utf-8")
    loaded = load_policy(path)
    assert loaded["pins"] == []
    key = "ef" * 32
    body = "&".join(
        (
            "label=Sub+CA",
            "take=descendants",
            f"descendants={key}",
            "back=/leaf/example-log/6",
        )
    ).encode("ascii")
    with listening(index, _COVERAGE, retention_path=path) as (_host, port):
        client = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            client.request(
                "POST",
                "/pin",
                body=body,
                headers={
                    "Content-Type": "application/x-www-form-urlencoded",
                    "Origin": f"http://127.0.0.1:{port}",
                    "Content-Length": str(len(body)),
                },
            )
            response = client.getresponse()
            status = response.status
            location = response.getheader("Location")
            response.read()
        finally:
            client.close()
    assert status == 303
    assert location == "/leaf/example-log/6?pinned=1"
    stored = load_policy(path)
    assert stored["pins"][0]["label"] == "Sub CA"
    assert stored["pins"][0]["descendants"] == key
    assert stored["pins"][0]["keep"] == "body"
    page = render_html(
        {
            "schema": "certledger.leaf-view/1",
            "grade": "observed",
            "log_slug": "example-log",
            "leaf_index": 6,
            "subject_cn": ["Sub CA"],
            "identity": "aa" * 32,
            "subject_spki": key,
            "issuer_spki": "12" * 32,
            "dns_names": ["ca.example"],
            "may_claim_absent": False,
        },
        "/leaf/example-log/6?pinned=1",
    ).decode("utf-8")
    assert 'id="pin"' in page
    assert "Certificates this key issues" in page
    assert "Pinned. A match of the attributes you chose is kept." in page
    assert 'href="/leaf/example-log/6#pin">Follow</a>' not in page


def test_a_bad_spki_is_refused_and_a_file_without_issuers_still_loads(tmp_path: Path) -> None:
    path = tmp_path / "retention.json"
    index = tmp_path / "index.sqlite"
    original = default_policy()
    del original["issuers"]
    path.write_text(json.dumps(original), encoding="utf-8")
    assert "issuers" not in json.loads(path.read_text(encoding="utf-8"))
    loaded = load_policy(path)
    assert loaded["issuers"] == []
    assert loaded["classes"]["subordinate-ca"]["keep"] == "body"
    assert loaded["classes"]["self-issued-ca"]["keep"] == "body"

    spki = "ab" * 32
    watched = loaded
    watched["issuers"] = [{"spki": spki, "keep": "body", "keep_days": None, "sample_percent": None}]
    save_policy(path, watched)
    before = path.read_bytes()

    bad = json.loads(before)
    bad["issuers"] = [{"spki": "ZZ", "keep": "body", "keep_days": None, "sample_percent": None}]
    refused_policy, problems = parse_policy(bad)
    assert refused_policy is None
    assert "issuer spki is 64 lowercase hex characters" in problems
    with pytest.raises(RetentionRejected):
        save_policy(path, bad)
    assert path.read_bytes() == before

    upper = json.loads(before)
    upper["issuers"][0]["spki"] = spki.upper()
    parsed, errors = parse_policy(upper)
    assert parsed is None
    assert "issuer spki is 64 lowercase hex characters" in errors

    duplicate = json.loads(before)
    duplicate["issuers"] = [
        watched["issuers"][0],
        {"spki": spki, "keep": "index", "keep_days": None, "sample_percent": None},
    ]
    parsed, errors = parse_policy(duplicate)
    assert parsed is None
    assert "duplicate issuer" in errors

    too_many = json.loads(before)
    too_many["issuers"] = [
        {"spki": f"{i:064x}", "keep": "index", "keep_days": None, "sample_percent": None}
        for i in range(65)
    ]
    with pytest.raises(RetentionRejected):
        save_policy(path, too_many)
    assert path.read_bytes() == before

    with listening(index, _COVERAGE, retention_path=path) as (_host, port):
        status, document = _get(port, "/admin")
        assert status == 200
        assert document["issuers"] == [
            {"spki": spki, "keep": "body", "keep_days": None, "sample_percent": None}
        ]
        status, checked = _get(port, f"/admin/check?issuer={spki}")
        assert status == 200
        assert checked["keep"] == "body"
        assert checked["chosen"] == {"source": "issuer", "value": spki}
        status, bad_check = _get(port, "/admin/check?issuer=ZZ")
        assert status == 400
        assert bad_check["grade"] == "refused"
        status, posted = _post_json(port, json.dumps(bad).encode("ascii"))
        assert status == 400
        assert posted["grade"] == "refused"
    assert path.read_bytes() == before


def _post_json(port: int, body: bytes) -> tuple[int, dict[str, Any]]:
    return _post_path(port, "/admin", body, {"Content-Type": "application/json"})
