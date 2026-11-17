"""HTML for a browser that asks for `text/html`.

The same documents the loopback reader already builds. A browser can follow a
hit to `/leaf/<slug>/<index>`. Clients that do not send `text/html` still
receive JSON.
"""

from __future__ import annotations

from collections.abc import Mapping
from html import escape
from typing import Any

from .retention import CLASS_LABELS, KEEP_LABELS, KEEPS, form_rows

__all__ = ["render_html"]


def render_html(document: Mapping[str, Any], path: str) -> bytes:
    """A page for `document`. Unknown shapes become a short note and the path."""
    schema = document.get("schema")
    if schema == "certledger.leaf-view/1":
        body = _leaf(document)
        title = _leaf_title(document)
    elif schema == "certledger.query-answer/1":
        body = _answer(document)
        query = document.get("query")
        raw_title = query.get("value") if isinstance(query, Mapping) else None
        title = raw_title if isinstance(raw_title, str) and raw_title else path
    elif schema == "certledger.query-aggregate/1":
        body = _aggregate(document)
        title = "Stored prefix"
    elif schema == "certledger.home/1":
        body = _home()
        title = "Stored prefix"
    elif schema == "certledger.admin/1":
        body = _admin(document)
        title = "Retention"
    elif schema == "certledger.key-reuse/1":
        body = _keys(document)
        title = "Key reuse"
    else:
        body = "<p>This path has no page.</p>"
        title = "certledger"
    page = (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        f"<title>{_esc(title)}</title>\n<style>\n{_CSS}\n</style>\n</head>\n<body>\n"
        f"{_nav()}\n{body}\n</body>\n</html>\n"
    )
    return page.encode("utf-8")


def _leaf(document: Mapping[str, Any]) -> str:
    if document.get("grade") != "observed":
        return (
            f"<h1>Leaf {_esc(document.get('log_slug'))} {_esc(document.get('leaf_index'))}</h1>"
            f"<p>Grade {_esc(document.get('grade'))}. The stored prefix did not yield this leaf.</p>"
            "<p>This page does not say the certificate is absent from the log.</p>"
        )
    flags = []
    if document.get("subordinate_ca"):
        flags.append("subordinate CA")
    if document.get("code_signing"):
        flags.append("code signing")
    if document.get("ca") is True and "subordinate CA" not in flags:
        flags.append("cA")
    flag_html = "".join(f'<span class="flag">{_esc(flag)}</span>' for flag in flags)
    rows = [
        ("Subject", document.get("subject")),
        ("Issuer", document.get("issuer")),
        ("Serial", document.get("serial")),
        ("Valid from", document.get("not_before")),
        ("Valid to", document.get("not_after")),
        ("Entry", document.get("entry_type")),
        ("Log", document.get("log_slug")),
        ("Leaf", document.get("leaf_index")),
        ("Identity", document.get("identity")),
        ("Key usage", ", ".join(document.get("key_usage") or [])),
        ("Extended key usage", ", ".join(document.get("extended_key_usage") or [])),
        ("DNS names", ", ".join(document.get("dns_names") or [])),
    ]
    body = "".join(
        f"<dt>{_esc(label)}</dt><dd>{_esc(value)}</dd>"
        for label, value in rows
        if value not in (None, "")
    )
    return (
        f'<h1>{_esc(_leaf_title(document))}</h1>\n<p class="flags">{flag_html}</p>\n'
        f"<dl>{body}</dl>\n"
        '<p class="limit">Stored prefix only. One path. This page does not say a certificate is absent from the log.</p>'
    )


def _answer(document: Mapping[str, Any]) -> str:
    query = document.get("query")
    kind = query.get("kind") if isinstance(query, Mapping) else ""
    value = query.get("value") if isinstance(query, Mapping) else ""
    hits = document.get("hits")
    rows = hits if isinstance(hits, list) else []
    items = []
    for hit in rows:
        if not isinstance(hit, Mapping):
            continue
        slug = hit.get("log_slug")
        index = hit.get("leaf_index")
        href = f"/leaf/{slug}/{index}"
        names = hit.get("names")
        label = ", ".join(names) if isinstance(names, list) and names else f"{slug} leaf {index}"
        items.append(
            '<li><a href="{href}">{label}</a> <span class="meta">{slug} leaf {index} serial {serial}</span></li>'.format(
                href=_esc(href),
                label=_esc(label),
                slug=_esc(slug),
                index=_esc(index),
                serial=_esc(hit.get("serial")),
            )
        )
    note = ""
    if document.get("truncated"):
        note = f"<p>Showing {len(rows)} of {_esc(document.get('hit_count'))}.</p>"
    return (
        f"<h1>{_esc(value or kind)}</h1>\n"
        f"<p>{_esc(document.get('hit_count'))} in the stored prefix. Grade {_esc(document.get('grade'))}.</p>\n"
        f"{note}<ul>{''.join(items)}</ul>\n"
        '<p class="limit">Stored prefix only. One path. An empty list does not say a certificate is absent from the log.</p>'
    )


def _aggregate(document: Mapping[str, Any]) -> str:
    return (
        "<h1>Stored prefix</h1>\n"
        f"<p>{_esc(document.get('leaves'))} leaves. Grade {_esc(document.get('grade'))}.</p>\n"
        "<ul>"
        f'<li><a href="/filter/subordinate-ca">Subordinate CAs</a>: {_esc(document.get("subordinate_ca"))}</li>'
        f'<li><a href="/filter/code-signing">Code signing</a>: {_esc(document.get("code_signing"))}</li>'
        "</ul>\n"
        '<p class="limit">Counts are the stored prefix. They do not say a certificate is absent from the log.</p>'
    )


def _home() -> str:
    return (
        "<h1>Stored prefix</h1>\n"
        "<ul>"
        '<li><a href="/filter/subordinate-ca">Subordinate CAs</a></li>'
        '<li><a href="/filter/code-signing">Code signing</a></li>'
        '<li><a href="/aggregates">Counts</a></li>'
        '<li><a href="/keys">Key reuse</a></li>'
        '<li><a href="/admin">Retention</a></li>'
        "</ul>\n"
        '<p class="limit">Each row opens the stored certificate. An empty list does not say a certificate is absent from the log.</p>'
    )


def _leaf_title(document: Mapping[str, Any]) -> str:
    names = document.get("subject_cn")
    if isinstance(names, list) and names:
        return str(names[0])
    subject = document.get("subject")
    if isinstance(subject, str) and subject:
        return subject
    return f"{document.get('log_slug')} leaf {document.get('leaf_index')}"


def _nav() -> str:
    return (
        "<nav>"
        '<a href="/">Home</a>'
        '<a href="/filter/subordinate-ca">Subordinate CAs</a>'
        '<a href="/filter/code-signing">Code signing</a>'
        '<a href="/aggregates">Counts</a>'
        '<a href="/keys">Key reuse</a>'
        '<a href="/admin">Retention</a>'
        "</nav>"
    )


def _keys(document: Mapping[str, Any]) -> str:
    keys = document.get("keys")
    rows = keys if isinstance(keys, list) else []
    items = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        digest = row.get("subject_spki_sha256")
        href = f"/spki/{digest}"
        items.append(
            "<tr>"
            f'<td><a href="{_esc(href)}">{_esc(row.get("prefix"))}</a></td>'
            f"<td>{_esc(row.get('identities'))}</td>"
            f"<td>{_esc(row.get('leaves'))}</td>"
            f"<td>{_esc(row.get('logs'))}</td>"
            "</tr>"
        )
    note = ""
    if document.get("truncated"):
        note = f"<p>Showing {len(items)} reused keys.</p>"
    return (
        "<h1>Key reuse</h1>\n"
        f"<p>{_esc(document.get('distinct_keys'))} distinct subject public keys. "
        f"{_esc(document.get('reused_keys'))} of them are on more than one certificate "
        f"({_esc(document.get('reused_identities'))} certificates). "
        f"{_esc(document.get('same_certificate_in_several_logs'))} keys are one certificate "
        "copied into more than one log.</p>\n"
        f"<p>The link is the first {_esc(document.get('prefix_bytes'))} bytes of the SHA-256 "
        "of the subject public key. "
        f"Prefix collisions in this index: {_esc(document.get('prefix_collisions'))}.</p>\n"
        f"{note}"
        "<table><thead><tr><th>Prefix</th><th>Certificates</th><th>Leaves</th><th>Logs</th></tr></thead>"
        f"<tbody>{''.join(items)}</tbody></table>\n"
        '<p class="limit">Stored prefix only. One path. A key that appears once is not a verdict, '
        "and this page does not say a certificate is missing from a log.</p>"
    )


def _admin(document: Mapping[str, Any]) -> str:
    policy = document.get("policy")
    if not isinstance(policy, Mapping):
        return "<p>This path has no page.</p>"
    rows = form_rows(policy)
    errors = document.get("errors")
    error_html = ""
    if isinstance(errors, list) and errors:
        items = "".join(f"<li>{_esc(item)}</li>" for item in errors)
        error_html = f'<ul class="errors">{items}</ul>'
    saved = (
        '<p class="saved">Saved. Stored certificates were left in place.</p>'
        if document.get("saved")
        else ""
    )
    decision = document.get("decision")
    decision_html = _decision(decision) if isinstance(decision, Mapping) else ""
    limits = policy.get("limits")
    limit_html = ""
    if isinstance(limits, list):
        items = "".join(f"<li>{_esc(line)}</li>" for line in limits if isinstance(line, str))
        limit_html = f'<ul class="limit">{items}</ul>\n'
    return (
        "<h1>Retention</h1>\n"
        "<p>This is the local store policy. A lookup pointer is kept for every certificate the crawl reads. "
        "A rule below chooses what else is kept: the certificate, the certificate for a number of days, "
        "or a sample of certificates. The strongest match wins. A domain set to a lookup pointer does not "
        "weaken a class set to keep the certificate.</p>\n"
        f"{saved}{error_html}{decision_html}"
        '<form method="post" action="/admin" autocomplete="off">\n'
        "<h2>What to keep</h2>\n"
        + _rule_table(
            ("Class", "Keep", "Days", "Sample %"),
            [
                (
                    _esc(row["label"]),
                    _keep_select(f"class.{row['id']}.keep", str(row["keep"]), unset=False),
                    _number(
                        f"class.{row['id']}.keep_days",
                        row["keep_days"],
                        "36500",
                        f"{row['label']} days",
                    ),
                    _number(
                        f"class.{row['id']}.sample_percent",
                        row["sample_percent"],
                        "100",
                        f"{row['label']} sample percent",
                    ),
                )
                for row in rows["classes"]
            ],
        )
        + "<h2>Extended key usage</h2>\n"
        "<p>A purpose with a rule is kept on its own. <code>anyExtendedKeyUsage</code> matches that purpose "
        "only. Code signing is also a class above.</p>\n"
        + _rule_table(
            ("Purpose", "Keep", "Days", "Sample %"),
            [
                (
                    _text(
                        f"eku.{row['index']}.purpose",
                        str(row["purpose"]),
                        "Purpose",
                    ),
                    _keep_select(f"eku.{row['index']}.keep", str(row["keep"]), unset=True),
                    _number(
                        f"eku.{row['index']}.keep_days", row["keep_days"], "36500", "Purpose days"
                    ),
                    _number(
                        f"eku.{row['index']}.sample_percent",
                        row["sample_percent"],
                        "100",
                        "Purpose sample percent",
                    ),
                )
                for row in rows["ekus"]
            ],
        )
        + "<h2>Domains</h2>\n"
        "<p>An exact name, or one label under a wildcard (<code>*.example.com</code>). "
        "The names already filled in are package and distribution hosts.</p>\n"
        + _sans_option(policy)
        + _rule_table(
            ("Domain", "Keep", "Days", "Sample %"),
            [
                (
                    _text(f"domain.{row['index']}.name", str(row["name"]), "Domain"),
                    _keep_select(f"domain.{row['index']}.keep", str(row["keep"]), unset=True),
                    _number(
                        f"domain.{row['index']}.keep_days", row["keep_days"], "36500", "Domain days"
                    ),
                    _number(
                        f"domain.{row['index']}.sample_percent",
                        row["sample_percent"],
                        "100",
                        "Domain sample percent",
                    ),
                )
                for row in rows["domains"]
            ],
        )
        + '<button type="submit">Save</button>\n</form>\n'
        + _check_form()
        + limit_html
        + '<p class="limit">This page does not say a certificate is missing from a log.</p>'
    )


def _decision(decision: Mapping[str, Any]) -> str:
    if decision.get("grade") == "refused":
        return ""
    keep = decision.get("keep")
    days = decision.get("keep_days")
    percent = decision.get("sample_percent")
    if keep == "days" and isinstance(days, int):
        sentence = f"Keep the certificate for {days} days."
    elif keep == "sample" and isinstance(percent, int) and isinstance(days, int):
        sentence = f"Keep a {percent} percent sample for {days} days."
    elif keep == "index":
        sentence = "Lookup pointer only."
    elif keep == "body":
        sentence = "Keep the certificate."
    else:
        sentence = "No rule matched."
    chosen = decision.get("chosen")
    because = ""
    if isinstance(chosen, Mapping):
        because = " " + _match_phrase(chosen)
    extras = []
    matches = decision.get("matches")
    if isinstance(matches, list) and isinstance(chosen, Mapping):
        for item in matches:
            if not isinstance(item, Mapping):
                continue
            if item.get("source") == chosen.get("source") and item.get("value") == chosen.get(
                "value"
            ):
                continue
            extras.append(_match_phrase(item).removesuffix("."))
    also = ""
    if extras:
        also = " Also matched " + ", ".join(extras) + "."
    return f'<p class="saved">{_esc(sentence)}{_esc(because)}{_esc(also)}</p>'


def _match_phrase(item: Mapping[str, Any]) -> str:
    source = item.get("source")
    value = item.get("value")
    if source == "domain":
        return f"Matched domain {value}."
    if source == "eku":
        return f"Matched purpose {value}."
    label = CLASS_LABELS.get(str(value), value)
    return f"Matched {label}."


def _sans_option(policy: Mapping[str, Any]) -> str:
    checked = " checked" if policy.get("include_sans") is not False else ""
    return (
        "<p><label>"
        f'<input type="checkbox" name="include_sans" value="1"{checked}> '
        "Match Subject Alternative Names as well as the subject common name"
        "</label></p>\n"
    )


def _check_form() -> str:
    return (
        '<form method="get" action="/admin/check">\n'
        "<h2>Check one certificate</h2>\n"
        "<p>Subject alternative names count when that option is checked.</p>\n"
        '<p><label>Subject common name <input type="text" name="name"></label> '
        '<label>Subject alternative names <input type="text" name="san"></label> '
        '<label>Purpose <input type="text" name="eku"></label></p>\n'
        "<p>"
        '<label><input type="checkbox" name="subordinate-ca" value="1"> Subordinate CA</label> '
        '<label><input type="checkbox" name="self-issued-ca" value="1"> Self-issued CA</label> '
        '<label><input type="checkbox" name="code-signing" value="1"> Code signing</label> '
        '<label><input type="checkbox" name="precert-signing" value="1"> Precertificate signing</label>'
        "</p>\n"
        '<button type="submit">Check</button>\n</form>\n'
    )


def _rule_table(headers: tuple[str, ...], rows: list[tuple[str, str, str, str]]) -> str:
    head = "".join(f"<th>{_esc(header)}</th>" for header in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>\n"


def _keep_select(name: str, current: str, *, unset: bool) -> str:
    options: list[tuple[str, str]] = [("", "No rule")] if unset else []
    options.extend((value, KEEP_LABELS[value]) for value in KEEPS)
    rendered = []
    for value, label in options:
        selected = " selected" if value == current else ""
        rendered.append(f'<option value="{_esc(value)}"{selected}>{_esc(label)}</option>')
    return f'<select name="{_esc(name)}">{"".join(rendered)}</select>'


def _number(name: str, value: object, upper: str, label: str) -> str:
    shown = "" if value in (None, "") else str(value)
    return (
        f'<input type="number" name="{_esc(name)}" min="1" max="{upper}" '
        f'value="{_esc(shown)}" aria-label="{_esc(label)}">'
    )


def _text(name: str, value: str, label: str) -> str:
    return (
        f'<input type="text" name="{_esc(name)}" value="{_esc(value)}" aria-label="{_esc(label)}">'
    )


def _esc(value: object) -> str:
    if value is None:
        return ""
    return escape(str(value), quote=True)


_CSS = """
body { font: 16px/1.45 system-ui, sans-serif; margin: 2rem auto; max-width: 56rem; color: #1c1c1c; padding: 0 1rem; }
nav a { margin-right: 1rem; }
h1 { font-size: 1.45rem; margin-bottom: 0.4rem; }
dl { display: grid; grid-template-columns: 11rem 1fr; gap: 0.35rem 1rem; }
dt { color: #555; }
dd { margin: 0; overflow-wrap: anywhere; }
.flag { display: inline-block; border: 1px solid #bbb; padding: 0.05rem 0.45rem; margin-right: 0.35rem; }
.meta { color: #555; }
.limit { color: #555; font-size: 0.9rem; }
ul { padding-left: 1.2rem; }
li { margin: 0.35rem 0; }
table { border-collapse: collapse; width: 100%; margin: 0.5rem 0 1rem; }
th, td { text-align: left; padding: 0.3rem 0.35rem; border-bottom: 1px solid #ddd; vertical-align: middle; }
select, input[type="text"], input[type="number"] { font: inherit; max-width: 100%; }
button { font: inherit; margin: 0.6rem 0 1.2rem; }
.errors { color: #8a1f1f; padding-left: 1.2rem; }
.saved { border: 1px solid #bbb; padding: 0.45rem 0.6rem; }
h2 { font-size: 1.1rem; margin-top: 1.4rem; }
"""
