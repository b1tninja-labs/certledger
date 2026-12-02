"""HTML for a browser that asks for `text/html`.

The same documents the loopback reader builds. A hit links to
`/leaf/<slug>/<index>` or `/spki/<hash>`. Clients that do not send `text/html`
still receive JSON. The style is in the page.
"""

from __future__ import annotations

import re
from collections.abc import Mapping
from html import escape
from typing import Any, cast
from urllib.parse import parse_qsl, urlencode

from .opsstatus import PAUSE_SENTENCE
from .retention import CLASS_LABELS, KEEP_LABELS, KEEPS, canonical_domain, form_rows

__all__ = ["render_html"]


def render_html(document: Mapping[str, Any], path: str) -> bytes:
    """A page for `document`. Unknown shapes become a short note and the path."""
    schema = document.get("schema")
    if schema == "certledger.leaf-view/1":
        body = _leaf(document, path)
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
    elif schema == "certledger.wall/1":
        body = _wall(document)
        title = "Poor issuance"
    elif schema == "certledger.ca-roster/1":
        body = _ca_roster(document, path)
        title = "Roots named by logs"
    elif schema == "certledger.root-detail/1":
        body = _root_detail(document, path)
        subject = document.get("subject")
        title = subject if isinstance(subject, str) and subject else "Root across logs"
    elif schema == "certledger.ca-tree/1":
        body = _ca_tree(document)
        title = "CA tree"
    elif schema == "certledger.admin/1":
        body = _admin(document)
        title = "Retention"
    elif schema == "certledger.ops-admin/1":
        body = _ops_admin(document)
        title = "Index status"
    elif schema == "certledger.index-status/1":
        body = _index_status(document)
        title = "Index status"
    elif schema == "certledger.key-reuse/1":
        body = _keys(document)
        title = "Key reuse"
    elif schema == "certledger.search-demand/1":
        body = _searches(document)
        title = "Searches"
    elif schema == "certledger.search-rescan/1":
        body = _rescan(document)
        title = "Search rescan"
    elif schema == "certledger.reissue/1":
        body = _reissue(document)
        title = "Reissuance"
    elif schema == "certledger.revocation-check/1":
        body = _revocation(document)
        title = "Revocation check"
    else:
        body = "<p>This path has no page.</p>"
        title = "certledger"
    wide = schema in {
        "certledger.ca-roster/1",
        "certledger.root-detail/1",
        "certledger.ca-tree/1",
        "certledger.query-answer/1",
        "certledger.key-reuse/1",
        "certledger.wall/1",
    }
    body_open = '<body class="wide">' if wide else "<body>"
    page = (
        '<!DOCTYPE html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
        '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
        f"<title>{_esc(title)}</title>\n<style>\n{_CSS}\n</style>\n</head>\n"
        f"{body_open}\n"
        f"{_nav()}\n<main>\n{body}\n</main>\n</body>\n</html>\n"
    )
    return page.encode("utf-8")


def _leaf(document: Mapping[str, Any], path: str = "") -> str:
    if document.get("grade") != "observed":
        return (
            f"<h1>Leaf {_esc(document.get('log_slug'))} "
            f'<span class="mono">{_esc(document.get("leaf_index"))}</span></h1>'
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
    parts: list[str] = []
    for label, value in rows:
        if value in (None, ""):
            continue
        css = ' class="mono"' if label in {"Serial", "Leaf", "Identity"} else ""
        parts.append(f"<dt>{_esc(label)}</dt><dd{css}>{_esc(value)}</dd>")
    flag_row = f'<p class="flags">{flag_html}</p>\n' if flag_html else ""
    pinned = (
        '<p class="saved">Pinned. A match of the attributes you chose is kept.</p>\n'
        if "pinned=1" in path
        else ""
    )
    slug = document.get("log_slug")
    index = document.get("leaf_index")
    opener = ""
    if isinstance(slug, str) and slug and isinstance(index, int) and not isinstance(index, bool):
        opener = _viewer("sheet", f"/leaf/{slug}/{index}")
    back = f"/leaf/{slug}/{index}" if isinstance(slug, str) and isinstance(index, int) else "/admin"
    return (
        f"<h1>{_esc(_leaf_title(document))}</h1>\n{flag_row}{pinned}"
        f'<p class="meta">{_esc(slug)} leaf <span class="mono">{_esc(index)}</span></p>\n'
        f"{_pin_form(_leaf_pin(document), back)}"
        f"{opener}"
        '<p class="limit">Stored prefix only. One path. This page does not say a certificate is absent from the log.</p>'
    )


_QUERY_TITLES = {
    "subordinate-ca": "Subordinate CAs",
    "code-signing": "Code signing",
}


def _leaf_pin(document: Mapping[str, Any]) -> dict[str, Any]:
    """Attributes of this leaf the follow form can offer."""
    names = document.get("subject_cn")
    subject = names[0] if isinstance(names, list) and names and isinstance(names[0], str) else ""
    raw_identity = document.get("identity")
    identity = raw_identity if isinstance(raw_identity, str) else ""
    subject_spki = _hex_value(document.get("subject_spki"))
    issuer_spki = _hex_value(document.get("issuer_spki"))
    dns = document.get("dns_names")
    hosts = []
    if isinstance(dns, list):
        for name in dns:
            if isinstance(name, str):
                canonical = canonical_domain(name)
                if canonical is not None:
                    hosts.append(canonical)
    label = subject or (f"certificate {identity[:12]}" if len(identity) == 64 else "")
    return {
        "label": label[:120],
        "identity": identity if len(identity) == 64 else "",
        "sha256": "",
        "subject_cn": subject[:200],
        "subject_spki": subject_spki,
        "descendants": subject_spki,
        "issuer": issuer_spki,
        "names": hosts,
    }


def _root_pin(document: Mapping[str, Any]) -> dict[str, Any]:
    sha = _hex_value(document.get("sha256"))
    raw_subject = document.get("subject")
    subject = raw_subject if isinstance(raw_subject, str) else ""
    common = _common_name(subject) or subject
    subject_spki = _hex_value(document.get("subject_spki"))
    label = common or (f"certificate {sha[:12]}" if sha else "")
    return {
        "label": label[:120],
        "identity": "",
        "sha256": sha,
        "subject_cn": common[:200],
        "subject_spki": subject_spki,
        "descendants": subject_spki,
        "issuer": "",
        "names": [],
    }


def _hex_value(value: object) -> str:
    if isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value):
        return value
    return ""


def _pin_form(offer: Mapping[str, Any], back: str) -> str:
    """Checkboxes for the attributes of one certificate. Each checked attribute is followed."""
    label = offer.get("label") if isinstance(offer.get("label"), str) else ""
    if not label:
        return ""
    boxes: list[str] = []
    pairs = (
        ("identity", "This certificate", "identity"),
        ("sha256", "This certificate", "sha256"),
        ("subject_cn", "This subject", "subject_cn"),
        ("subject_spki", "This key", "subject_spki"),
        ("descendants", "Certificates this key issues", "descendants"),
        ("issuer", "Same issuer", "issuer"),
    )
    for take, caption, field in pairs:
        value = offer.get(field)
        if not isinstance(value, str) or value == "":
            continue
        boxes.append(
            "<label>"
            f'<input type="checkbox" name="take" value="{take}"> {_esc(caption)}'
            "</label> "
            f'<input type="hidden" name="{field}" value="{_esc(value)}">'
        )
    names = offer.get("names")
    if isinstance(names, list) and names:
        hidden = "".join(
            f'<input type="hidden" name="name" value="{_esc(name)}">'
            for name in names
            if isinstance(name, str)
        )
        shown = ", ".join(name for name in names if isinstance(name, str))
        boxes.append(
            "<label>"
            f'<input type="checkbox" name="take" value="names"> DNS names {_esc(shown)}'
            f"</label> {hidden}"
        )
    if not boxes:
        return ""
    return (
        '<form id="pin" method="post" action="/pin" autocomplete="off">\n'
        "<h2>Follow</h2>\n"
        "<p>Check the attributes to keep. A later certificate matches when any checked "
        "attribute matches. Pinning does not delete stored certificates.</p>\n"
        f'<input type="hidden" name="back" value="{_esc(back)}">\n'
        f'<input type="hidden" name="label" value="{_esc(label)}">\n'
        f"<p>{''.join(boxes)}</p>\n"
        '<button type="submit">Pin</button>\n</form>\n'
    )


def _answer(document: Mapping[str, Any]) -> str:
    query = document.get("query")
    kind = query.get("kind") if isinstance(query, Mapping) else ""
    value = query.get("value") if isinstance(query, Mapping) else ""
    title = _QUERY_TITLES.get(value, "") if isinstance(value, str) else ""
    if not title:
        title = value if isinstance(value, str) and value else cast("str", kind)
    hits = document.get("hits")
    rows = hits if isinstance(hits, list) else []
    body: list[str] = []
    for hit in rows:
        if isinstance(hit, Mapping):
            rendered = _hit_row(hit, prefer_cn=kind == "filter", follow=kind == "filter")
            if rendered:
                body.append(rendered)
    note = ""
    if document.get("truncated"):
        note = f"<p>Showing {len(body)} of {_esc(document.get('hit_count'))}.</p>\n"
    table = (
        "<table><thead><tr>"
        "<th>Certificate</th><th>Log</th>"
        '<th class="num">Leaf</th><th>Issuer</th>'
        "</tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table>\n"
        if body
        else "<p>No certificate in this stored prefix matches.</p>\n"
    )
    return (
        f"<h1>{_esc(title)}</h1>\n"
        f"<p>{_esc(document.get('hit_count'))} in the stored prefix. "
        f"Grade {_esc(document.get('grade'))}. "
        "Choose a certificate to decode the stored bytes.</p>\n"
        f"{note}{table}"
        '<p class="limit">Stored prefix only. One path. An empty list does not say a certificate is absent from the log.</p>\n'
        f"{_viewer('drawer')}"
    )


def _hit_row(hit: Mapping[str, Any], *, prefer_cn: bool = False, follow: bool = False) -> str:
    slug = hit.get("log_slug")
    index = hit.get("leaf_index")
    if (
        not isinstance(slug, str)
        or slug == ""
        or isinstance(index, bool)
        or not isinstance(index, int)
    ):
        return ""
    names = hit.get("names")
    dns = (
        [name for name in names if isinstance(name, str) and name]
        if isinstance(names, list)
        else []
    )
    serial = hit.get("serial")
    serial_text = serial if isinstance(serial, str) else ""
    subject_cn = hit.get("subject_cn")
    cn_text = subject_cn if isinstance(subject_cn, str) else ""
    if prefer_cn and cn_text:
        label = cn_text
    elif dns:
        shown = dns[:3]
        label = ", ".join(shown)
        extra = len(dns) - len(shown)
        if extra:
            label = f"{label} +{extra}"
    elif cn_text:
        label = cn_text
    elif serial_text:
        label = serial_text
    else:
        label = f"{slug} {index}"
    href = f"/leaf/{slug}/{index}"
    follow_link = f' <a href="{_esc(href)}#pin">Follow</a>' if follow else ""
    meta = serial_text if label != serial_text and serial_text else ""
    serial_line = f'<div class="meta mono">{_esc(meta)}</div>' if meta else ""
    return (
        "<tr>"
        f'<td><a class="cert" href="{_esc(href)}">{_esc(label)}</a>{follow_link}{serial_line}</td>'
        f"<td>{_esc(slug)}</td>"
        f'<td class="num mono">{index}</td>'
        f"<td>{_digest(hit.get('issuer'))}</td>"
        "</tr>\n"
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
        "<p>This is the stored prefix.</p>\n"
        '<form action="/find" method="get">\n'
        '<p><label>Name <input name="name" type="text" autocomplete="off" spellcheck="false">'
        "</label></p>\n"
        '<button type="submit">Look up</button>\n'
        "</form>\n"
        '<ul class="index">\n'
        '<li><a href="/keys">Key reuse</a></li>\n'
        '<li><a href="/reissue">Reissuance</a></li>\n'
        '<li><a href="/wall">Poor issuance</a></li>\n'
        '<li><a href="/searches">Searches</a></li>\n'
        '<li><a href="/cas">Log roots</a></li>\n'
        '<li><a href="/cas/tree">CA tree</a></li>\n'
        '<li><a href="/aggregates">Counts</a></li>\n'
        '<li><a href="/status">Index status</a></li>\n'
        '<li><a href="/admin">Retention</a></li>\n'
        '<li><a href="/admin/status">Operator status</a></li>\n'
        '<li><a href="/filter/subordinate-ca">Subordinate CAs</a></li>\n'
        '<li><a href="/filter/code-signing">Code signing</a></li>\n'
        "</ul>\n"
        '<p class="limit">A row is what this prefix holds, and an empty list does not say '
        "a certificate is missing from a log.</p>"
    )


def _reissue(document: Mapping[str, Any]) -> str:
    pairs = document.get("pairs")
    rows: list[str] = []
    if isinstance(pairs, list):
        for pair in pairs:
            if not isinstance(pair, Mapping):
                continue
            name = pair.get("name")
            order = pair.get("order")
            earlier = pair.get("earlier")
            link = ""
            if isinstance(earlier, Mapping):
                slug = earlier.get("log_slug")
                index = earlier.get("leaf_index")
                if isinstance(slug, str) and isinstance(index, int):
                    link = f' <a href="/reissue/{_esc(slug)}/{index}">Ask about the earlier one</a>'
            label = name if isinstance(name, str) else ""
            kind = order if isinstance(order, str) else ""
            rows.append(f'<li><span class="mono">{_esc(label)}</span> {_esc(kind)}{link}</li>\n')
    crowded = document.get("crowded_names")
    count = crowded if isinstance(crowded, int) else 0
    return (
        "<h1>Reissuance</h1>\n"
        "<p>Each row is one DNS name with exactly two certificates from one issuer. "
        "The earlier leaf is the one to ask a CRL about. The log entry has no reason.</p>\n"
        f'<ul class="index">\n{"".join(rows)}</ul>\n'
        f'<p class="limit">{count} names have more than two certificates under one issuer '
        "and are not paired here. A CRL link is fetched by the browser. "
        '<span class="mono">?fetch=1</span> asks this reader to download it.</p>'
    )


def _revocation(document: Mapping[str, Any]) -> str:
    urls = document.get("crl_urls")
    items: list[str] = []
    if isinstance(urls, list):
        for url in urls:
            if isinstance(url, str):
                items.append(f'<li><a href="{_esc(url)}">{_esc(url)}</a></li>\n')
    responders = document.get("ocsp_urls")
    ocsp: list[str] = []
    if isinstance(responders, list):
        for url in responders:
            if isinstance(url, str):
                ocsp.append(f'<li><span class="mono">{_esc(url)}</span></li>\n')
    slug = document.get("log_slug")
    index = document.get("leaf_index")
    fetch_link = ""
    if isinstance(slug, str) and isinstance(index, int):
        fetch_link = (
            f'<p><a href="/reissue/{_esc(slug)}/{index}?fetch=1">'
            "Ask this reader to download the first CRL</a></p>\n"
        )
    listed = document.get("listed")
    reason = document.get("reason")
    outcome = ""
    if listed is True:
        text = reason if isinstance(reason, str) else ""
        outcome = f"<p>This CRL lists the serial. Reason: {_esc(text)}.</p>\n"
    elif listed is False:
        outcome = (
            "<p>This CRL does not list the serial. That is not a statement that "
            "the certificate is current.</p>\n"
        )
    note = document.get("note")
    note_html = f"<p>{_esc(note)}</p>\n" if isinstance(note, str) and note else ""
    return (
        "<h1>Revocation check</h1>\n"
        "<p>The log does not record a revocation reason. These are the CRL URLs "
        "written in the certificate. The browser opens them.</p>\n"
        f"<ul>\n{''.join(items)}</ul>\n"
        "<p>OCSP URLs are listed and not requested. An OCSP check is a POST.</p>\n"
        f"<ul>\n{''.join(ocsp)}</ul>\n"
        f"{fetch_link}{outcome}{note_html}"
        '<p class="limit">The CRL signature was not checked. One path.</p>'
    )


def _wall(document: Mapping[str, Any]) -> str:
    rules = document.get("rules")
    sections: list[str] = []
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, Mapping):
                sections.append(_wall_rule(rule))
    note = document.get("note")
    note_html = f"<p>{_esc(_sentence(note))}</p>\n" if isinstance(note, str) and note else ""
    return (
        "<h1>Poor issuance</h1>\n"
        "<p>A rule names certificates this prefix holds.</p>\n"
        f"{note_html}{''.join(sections)}"
        '<p class="limit">Stored prefix only. One path.</p>\n'
        f"{_viewer('drawer')}"
    )


def _wall_rule(rule: Mapping[str, Any]) -> str:
    count = rule.get("count")
    tally = ""
    if count is not None and not isinstance(count, bool):
        tally = f"<p>Count {_esc(count)}.</p>\n"
    return (
        "<section>\n"
        f"<h2>{_esc(rule.get('title'))}</h2>\n"
        f"{tally}{_group_table(rule.get('groups'))}{_hit_table(rule.get('hits'))}"
        "</section>\n"
    )


def _group_table(groups: object) -> str:
    if not isinstance(groups, list):
        return ""
    rows: list[str] = []
    for group in groups:
        if not isinstance(group, Mapping):
            continue
        rows.append(
            "<tr>"
            f"<td>{_digest(group.get('issuer'))}</td>"
            f'<td class="num">{_esc(group.get("bit_length"))}</td>'
            f'<td class="num">{_esc(group.get("certificates"))}</td>'
            "</tr>"
        )
    if not rows:
        return ""
    return (
        "<table><thead><tr>"
        '<th>Issuer</th><th class="num">Bits</th><th class="num">Certificates</th>'
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>\n"
    )


def _hit_table(hits: object) -> str:
    if not isinstance(hits, list):
        return ""
    rows: list[str] = []
    for hit in hits:
        if not isinstance(hit, Mapping):
            continue
        leaf = _leaf_link(hit)
        key = _spki_link(hit)
        if not leaf and not key:
            continue
        rows.append(f'<tr><td class="mono">{leaf}</td><td class="mono">{key}</td></tr>')
    if not rows:
        return ""
    return (
        "<table><thead><tr>"
        "<th>Leaf</th><th>Subject public key</th>"
        "</tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>\n"
    )


def _sentence(note: str) -> str:
    text = note[:1].upper() + note[1:]
    if text[-1] not in ".!?":
        text = f"{text}."
    return text


def _leaf_link(hit: Mapping[str, Any]) -> str:
    slug = hit.get("log_slug")
    index = hit.get("leaf_index")
    if not isinstance(slug, str) or slug == "" or isinstance(index, bool) or index is None:
        return ""
    if not isinstance(index, int | str) or index == "":
        return ""
    href = f"/leaf/{slug}/{index}"
    return f'<a class="cert" href="{_esc(href)}">{_esc(slug)} {_esc(index)}</a>'


def _spki_link(hit: Mapping[str, Any]) -> str:
    digest = hit.get("subject_spki_sha256")
    if not isinstance(digest, str) or digest == "":
        return ""
    return f'<a href="/spki/{_esc(digest)}">{_esc(digest)}</a>'


_ROOT_POLICY = (
    "<p>A log may publish the roots it accepts. The list is unsigned. "
    "One log is not enough, and two logs of one operator are still one operator.</p>\n"
    "<p>Chrome's CT policy, as recorded for this project, asks an embedded SCT for "
    "timestamps from at least two distinct logs when the certificate lifetime is 180 days "
    "or less, and three when it is longer. At least two of those timestamps must come from "
    "distinct operators. An operator is a separate entry in the operators section of Chrome's "
    "log list, and Chrome judges that operator at the time the timestamp was issued.</p>\n"
    "<p>That rule is about signed timestamps. This page borrows the operator unit for a "
    "comparison of unsigned lists. A certificate counts as named by two or more operators "
    "when at least two operators' captured lists include it. The operator name is the one "
    "on the log list we captured. A log can change hands, and this snapshot does not replay "
    "that history. Two operators naming a certificate are two unsigned claims, and they may "
    "both be a copy of one root program. Meeting the count does not make the certificate a "
    "trust anchor, and falling short does not make it malicious. "
    "A root program trust anchor is a different pile.</p>\n"
)


def _ca_roster(document: Mapping[str, Any], path: str) -> str:
    total = document.get("issuer_files")
    count = ""
    if isinstance(total, int) and not isinstance(total, bool):
        word = "issuer file" if total == 1 else "issuer files"
        count = f"<p>{total} {word}.</p>\n"
    logs = document.get("logs")
    rows: list[str] = []
    if isinstance(logs, list):
        for row in logs:
            if not isinstance(row, Mapping):
                continue
            rows.append(
                "<tr>"
                f"<td>{_esc(row.get('slug'))}</td>"
                f'<td class="num">{_esc(row.get("issuer_files"))}</td>'
                "</tr>"
            )
    table = ""
    if rows:
        table = (
            "<table><thead><tr>"
            '<th>Log</th><th class="num">Issuer files</th>'
            "</tr></thead>"
            f"<tbody>{''.join(rows)}</tbody></table>\n"
        )
    matrix = document.get("root_matrix")
    comparison = _root_matrix(matrix, path) if isinstance(matrix, Mapping) else _agreement(document)
    return (
        "<h1>Roots named by logs</h1>\n"
        "<p>Choose a certificate to decode the stored bytes.</p>\n"
        f"{_ROOT_POLICY}"
        f"{comparison}"
        '<h2 id="chain-files">Chain certificates stored beside leaves</h2>\n'
        "<p>These files are chain certificates a log served beside a leaf. "
        "The log signature does not cover them.</p>\n"
        '<p><a href="/cas/tree">CA tree</a></p>\n'
        f"{count}{table}"
        '<p class="limit">Stored prefix only. One path.</p>\n'
        f"{_viewer('drawer')}"
    )


def _root_matrix(matrix: Mapping[str, Any], path: str) -> str:
    operators = matrix.get("operators")
    logs = matrix.get("logs")
    rows = matrix.get("rows")
    if not isinstance(operators, list) or not isinstance(logs, list) or not isinstance(rows, list):
        return ""
    query = _cas_query(path)
    names = [
        item.get("name")
        for item in operators
        if isinstance(item, Mapping) and isinstance(item.get("name"), str)
    ]
    chosen = query.get("operator", "")
    if chosen not in names:
        query = {key: value for key, value in query.items() if key != "operator"}
        chosen = ""
    log_columns = chosen
    needle = query.get("q", "").casefold()
    subset = query.get("set", "")
    left, right = _pair_names(query, names)
    if left == "" or right == "":
        query = {key: value for key, value in query.items() if key not in {"left", "right"}}
    operator_logs = _operator_log_count(operators, chosen)
    depth = _depth_count(query)
    pattern = _pattern_indexes(logs, chosen, query.get("pattern", ""))
    operator_indexes = _operator_indexes(logs, chosen)
    log_index = _log_index(logs, chosen, query.get("log", ""))
    if log_index is None:
        query = {key: value for key, value in query.items() if key != "log"}
    filtered = [
        row
        for row in rows
        if isinstance(row, Mapping)
        and _matrix_match(
            row,
            subset,
            needle,
            operator=chosen,
            operator_logs=operator_logs,
            left=left,
            right=right,
            log_index=log_index,
            depth=depth,
            pattern=pattern,
            operator_indexes=operator_indexes,
        )
    ]
    overview = "" if chosen or left else _fanout_section(matrix.get("fanout"))
    same = "" if log_index is not None else _same_sets(matrix.get("fanout"), chosen)
    return (
        f"{_matrix_summary(matrix.get('summary'), query)}"
        f"{overview}"
        f"{same}"
        f"{_log_table(matrix.get('fanout'), chosen, query)}"
        f"{_matrix_form(query, chosen)}"
        f"{_operator_links(operators, query, log_columns)}"
        f"{_matrix_table(operators, logs, filtered, len(rows), log_columns, query)}"
    )


def _operator_log_count(operators: list[Any], name: str) -> int:
    for item in operators:
        if isinstance(item, Mapping) and item.get("name") == name:
            count = item.get("logs")
            if isinstance(count, int) and not isinstance(count, bool):
                return count
    return 0


def _pair_names(query: Mapping[str, str], names: list[Any]) -> tuple[str, str]:
    known = {name for name in names if isinstance(name, str)}
    left = query.get("left", "")
    right = query.get("right", "")
    if left not in known or right not in known or left == right:
        return "", ""
    return left, right


def _log_index(logs: list[Any], operator: str, slug: str) -> int | None:
    if operator == "" or slug == "":
        return None
    for log in logs:
        if not isinstance(log, Mapping):
            continue
        if log.get("operator") != operator or log.get("slug") != slug:
            continue
        index = log.get("i")
        if isinstance(index, int) and not isinstance(index, bool):
            return index
    return None


def _matrix_match(
    row: Mapping[str, Any],
    subset: str,
    needle: str,
    *,
    operator: str,
    operator_logs: int,
    left: str,
    right: str,
    log_index: int | None,
    depth: int | None,
    pattern: set[int] | None,
    operator_indexes: set[int],
) -> bool:
    count = row.get("operators")
    by_operator = row.get("by_operator")
    if not isinstance(by_operator, Mapping):
        by_operator = {}
    if subset == "one-operator" and count != 1:
        return False
    if subset == "two-operators" and (
        isinstance(count, bool) or not isinstance(count, int) or count < 2
    ):
        return False
    if subset == "every-list" and _listed_count(by_operator, operator) != operator_logs:
        return False
    if subset == "one-list" and _listed_count(by_operator, operator) != 1:
        return False
    if subset == "some-lists" and not (
        operator_logs > 1 and 1 < _listed_count(by_operator, operator) < operator_logs
    ):
        return False
    if subset == "depth" and (depth is None or _listed_count(by_operator, operator) != depth):
        return False
    if subset == "pattern" and not _on_pattern(row, pattern, operator_indexes):
        return False
    if subset == "only-operator" and (count != 1 or _listed_count(by_operator, operator) < 1):
        return False
    if subset == "shared" and (
        _listed_count(by_operator, left) < 1 or _listed_count(by_operator, right) < 1
    ):
        return False
    if subset == "only-left" and (
        _listed_count(by_operator, left) < 1 or _listed_count(by_operator, right) != 0
    ):
        return False
    if subset == "only-right" and (
        _listed_count(by_operator, right) < 1 or _listed_count(by_operator, left) != 0
    ):
        return False
    if log_index is not None:
        listed = row.get("listed")
        on_log = isinstance(listed, list) and log_index in listed
        if subset == "off-log":
            if on_log or _listed_count(by_operator, operator) < 1:
                return False
        elif not on_log:
            return False
    if not needle:
        return True
    subject = row.get("subject") if isinstance(row.get("subject"), str) else ""
    sha = row.get("sha256") if isinstance(row.get("sha256"), str) else ""
    return needle in f"{subject} {sha}".casefold()


def _operator_indexes(logs: list[Any], operator: str) -> set[int]:
    found: set[int] = set()
    if operator == "":
        return found
    for log in logs:
        if not isinstance(log, Mapping) or log.get("operator") != operator:
            continue
        index = log.get("i")
        if isinstance(index, int) and not isinstance(index, bool):
            found.add(index)
    return found


def _pattern_indexes(logs: list[Any], operator: str, raw: str) -> set[int] | None:
    """Log indexes named by a comma-separated slug list, or None when it does not match."""
    if operator == "" or raw == "":
        return None
    wanted = [part for part in raw.split(",") if part]
    if not wanted or len(set(wanted)) != len(wanted):
        return None
    found: set[int] = set()
    for log in logs:
        if not isinstance(log, Mapping) or log.get("operator") != operator:
            continue
        slug = log.get("slug")
        index = log.get("i")
        if slug in wanted and isinstance(index, int) and not isinstance(index, bool):
            found.add(index)
    if len(found) != len(wanted):
        return None
    return found


def _on_pattern(
    row: Mapping[str, Any], pattern: set[int] | None, operator_indexes: set[int]
) -> bool:
    if pattern is None:
        return False
    listed = row.get("listed")
    if not isinstance(listed, list):
        return False
    on = {index for index in listed if isinstance(index, int) and index in operator_indexes}
    return on == pattern


def _depth_count(query: Mapping[str, str]) -> int | None:
    raw = query.get("depth", "")
    if raw.isdigit() and raw != "0":
        return int(raw)
    return None


def _listed_count(by_operator: Mapping[str, Any], name: str) -> int:
    if name == "":
        return 0
    count: object = by_operator.get(name, 0)
    if isinstance(count, bool) or not isinstance(count, int):
        return 0
    return count


def _fanout_section(fanout: object) -> str:
    if not isinstance(fanout, Mapping):
        return ""
    operators = fanout.get("operators")
    pairs = fanout.get("pairs")
    if not isinstance(operators, list) or not isinstance(pairs, list):
        return ""
    within = _fanout_operators(operators)
    across = _fanout_pairs(pairs)
    included = _fanout_containments(fanout.get("containments"))
    gaps = _fanout_gaps(fanout.get("gaps"))
    solo = _fanout_solo(operators)
    inside = _fanout_within(fanout.get("within"))
    cohorts = _fanout_cohorts(fanout.get("cohorts"))
    if (
        not within
        and not across
        and not included
        and not gaps
        and not solo
        and not inside
        and not cohorts
    ):
        return ""
    return (
        "<h2>Fan-out</h2>\n"
        "<p>Inside one operator, on every list means each of that operator's captured "
        "lists includes the certificate. On some lists means more than one list and "
        "not every list. On one list means exactly one list of an operator that has "
        "more than one. Distinct lists is how many different certificate sets that "
        "operator published. "
        "Across two operators, pairs are ordered by the share of the smaller operator's "
        "list that the other operator includes. On both means each operator includes "
        "the certificate on at least one list.</p>\n"
        f"{included}{gaps}{solo}{inside}{cohorts}{within}{across}"
    )


def _fanout_operators(operators: list[Any]) -> str:
    rows: list[str] = []
    for item in operators:
        if not isinstance(item, Mapping) or not isinstance(item.get("name"), str):
            continue
        name = item["name"]
        rows.append(
            "<tr>"
            f'<td><a href="{_esc(_cas_href({}, operator=name))}">{_esc(name)}</a></td>'
            f'<td class="num">{_esc(item.get("logs"))}</td>'
            f'<td class="num">{_esc(item.get("distinct_lists"))}</td>'
            f'<td class="num">{_esc(item.get("certificates"))}</td>'
            f'<td class="num"><a href="{_esc(_cas_href({}, operator=name, set="every-list"))}">'
            f"{_esc(item.get('on_every_list'))}</a></td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, operator=name, set="some-lists"))}">'
            f"{_esc(item.get('on_some_lists'))}</a></td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, operator=name, set="one-list"))}">'
            f"{_esc(item.get('on_one_list'))}</a></td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, operator=name, set="only-operator"))}">'
            f"{_esc(item.get('only_this_operator'))}</a></td>"
            f"<td>{_pattern_links(name, item)}</td>"
            "</tr>"
        )
    if not rows:
        return ""
    return (
        "<h3>Inside one operator</h3>\n"
        '<table><thead><tr><th>Operator</th><th class="num">Logs</th>'
        '<th class="num">Distinct lists</th><th class="num">Certificates</th>'
        '<th class="num">On every list</th><th class="num">On some lists</th>'
        '<th class="num">On one list</th><th class="num">Only this operator</th>'
        "<th>The lists they share</th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>\n"
    )


def _pattern_links(name: str, item: Mapping[str, Any]) -> str:
    patterns = item.get("patterns")
    if not isinstance(patterns, list):
        return _depth_links(name, item)
    parts: list[str] = []
    for bucket in patterns[:3]:
        if not isinstance(bucket, Mapping):
            continue
        count = bucket.get("certificates")
        logs = bucket.get("logs")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or not isinstance(logs, list)
            or not logs
        ):
            continue
        slugs = [slug for slug in logs if isinstance(slug, str) and slug]
        if len(slugs) != len(logs):
            continue
        href = _cas_href({}, operator=name, set="pattern", pattern=",".join(slugs))
        label = _group_label(slugs)
        title = ", ".join(slugs)
        parts.append(f'<a href="{_esc(href)}" title="{_esc(title)}">{count} on {_esc(label)}</a>')
    if parts:
        return ", ".join(parts)
    return _depth_links(name, item)


def _depth_links(name: str, item: Mapping[str, Any]) -> str:
    depths = item.get("depths")
    logs = item.get("logs")
    if not isinstance(depths, list) or not isinstance(logs, int) or isinstance(logs, bool):
        return ""
    if logs < 2 or len(depths) < 2:
        return ""
    parts: list[str] = []
    for bucket in depths[:3]:
        if not isinstance(bucket, Mapping):
            continue
        count = bucket.get("certificates")
        listed = bucket.get("lists")
        if (
            isinstance(count, bool)
            or not isinstance(count, int)
            or isinstance(listed, bool)
            or not isinstance(listed, int)
        ):
            continue
        href = _cas_href({}, operator=name, set="depth", depth=str(listed))
        parts.append(f'<a href="{_esc(href)}">{count} on {listed} of {logs}</a>')
    return ", ".join(parts)


def _fanout_containments(rows: object) -> str:
    if not isinstance(rows, list) or not rows:
        return ""
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name")
        inside = row.get("inside")
        count = row.get("certificates")
        if not isinstance(name, str) or not isinstance(inside, list) or not inside:
            continue
        if isinstance(count, bool) or not isinstance(count, int):
            continue
        shown = row.get("direct")
        names = shown if isinstance(shown, list) and shown else inside
        links = []
        for other in names:
            if not isinstance(other, str):
                continue
            href = _cas_href({}, left=name, right=other, set="shared")
            links.append(f'<a href="{_esc(href)}">{_esc(other)}</a>')
        if not links:
            continue
        noun = "certificate" if count == 1 else "certificates"
        items.append(
            f"<li>{_esc(name)} ({count} {noun}) is included in the lists of {', '.join(links)}.</li>"
        )
    if not items:
        return ""
    return (
        "<h3>Included in another operator</h3>\n"
        "<p>Each of these operators' captured certificates is included in the next "
        "operator's lists. That next operator may itself be included further down. "
        "The link opens the certificates they both include.</p>\n"
        f"<ul>{''.join(items)}</ul>\n"
    )


def _fanout_gaps(gaps: object) -> str:
    if not isinstance(gaps, Mapping):
        return ""
    added = _gap_added(gaps.get("added"))
    short = _gap_short(gaps.get("short"))
    apart = _gap_apart(gaps.get("apart"))
    near = _gap_short(gaps.get("near"))
    if not added and not short and not apart and not near:
        return ""
    near_html = ""
    if near:
        near_html = (
            "<h3>A short list beside a long one</h3>\n"
            "<p>One operator's captured certificates are included in the other except "
            "for 7 to 13 certificates. The longer side stays a count.</p>\n"
            f"{near}"
        )
    few = ""
    if added or short or apart:
        few = (
            "<h3>A few certificates apart</h3>\n"
            "<p>A difference of at most six certificates is named here. A longer difference "
            "stays a count on the pair.</p>\n"
            f"{added}{short}{apart}"
        )
    return f"{few}{near_html}"


def _fanout_solo(operators: list[Any]) -> str:
    items: list[str] = []
    for item in operators:
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        count = item.get("only_this_operator")
        solo = item.get("solo")
        if not isinstance(name, str) or isinstance(count, bool) or not isinstance(count, int):
            continue
        if count < 1 or not isinstance(solo, Mapping):
            continue
        noun = "certificate" if count == 1 else "certificates"
        named = _gap_certs(solo.get("certificates"))
        if named:
            items.append(
                f"<li>{_esc(name)} includes {count} {noun} no other operator includes: {named}.</li>"
            )
            continue
        bits: list[str] = []
        patterns = solo.get("patterns")
        if isinstance(patterns, list):
            for pattern in patterns:
                if not isinstance(pattern, Mapping):
                    continue
                logs = pattern.get("logs")
                certificates = pattern.get("certificates")
                if (
                    not isinstance(logs, list)
                    or isinstance(certificates, bool)
                    or not isinstance(certificates, int)
                ):
                    continue
                slugs = [slug for slug in logs if isinstance(slug, str) and slug]
                if not slugs:
                    continue
                label = _group_label(slugs)
                detail = _gap_certs(pattern.get("named"))
                suffix = f": {detail}" if detail else ""
                bits.append(f"{certificates} on {_esc(label)}{suffix}")
        if not bits:
            continue
        items.append(
            f"<li>{_esc(name)} includes {count} {noun} no other operator includes. "
            f"{'. '.join(bits)}.</li>"
        )
    if not items:
        return ""
    return (
        "<h3>Only this operator</h3>\n"
        "<p>These certificates are included by one operator. A set of at most twelve "
        "is named. A longer set names the logs, and names the certificates when a "
        "single log pattern holds at most eight.</p>\n"
        f"<ul>{''.join(items)}</ul>\n"
    )


def _gap_added(rows: object) -> str:
    if not isinstance(rows, list):
        return ""
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        inner = row.get("inner")
        outer = row.get("outer")
        added = row.get("added")
        if not isinstance(inner, str) or not isinstance(outer, str):
            continue
        if isinstance(added, bool) or not isinstance(added, int) or added < 1:
            continue
        noun = "certificate" if added == 1 else "certificates"
        names = _gap_certs(row.get("certificates"))
        detail = f": {names}" if names else ""
        items.append(f"<li>{_esc(outer)} adds {added} {noun} to {_esc(inner)}'s list{detail}.</li>")
    if not items:
        return ""
    return f"<ul>{''.join(items)}</ul>\n"


def _gap_short(rows: object) -> str:
    if not isinstance(rows, list):
        return ""
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = row.get("name")
        other = row.get("other")
        missing = row.get("missing")
        extra = row.get("other_extra")
        if not isinstance(name, str) or not isinstance(other, str):
            continue
        if isinstance(missing, bool) or not isinstance(missing, int) or missing < 1:
            continue
        noun = "certificate" if missing == 1 else "certificates"
        names = _gap_certs(row.get("certificates"))
        detail = f": {names}" if names else ""
        further = ""
        if isinstance(extra, int) and not isinstance(extra, bool) and extra > missing:
            further = f" {_esc(other)}'s list has {extra} further certificates."
        href = _cas_href({}, left=name, right=other, set="only-left")
        items.append(
            f"<li>{_esc(name)} is in {_esc(other)} except "
            f'<a href="{_esc(href)}">{missing} {noun}</a>{detail}.{further}</li>'
        )
    if not items:
        return ""
    return f"<ul>{''.join(items)}</ul>\n"


def _gap_apart(rows: object) -> str:
    if not isinstance(rows, list):
        return ""
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        left = row.get("left")
        right = row.get("right")
        only_left = row.get("only_left")
        only_right = row.get("only_right")
        if not isinstance(left, str) or not isinstance(right, str):
            continue
        if isinstance(only_left, bool) or not isinstance(only_left, int) or only_left < 1:
            continue
        if isinstance(only_right, bool) or not isinstance(only_right, int) or only_right < 1:
            continue
        left_names = _gap_certs(row.get("left_only"))
        right_names = _gap_certs(row.get("right_only"))
        sides = []
        if left_names:
            sides.append(f"{_esc(left)}: {left_names}")
        if right_names:
            sides.append(f"{_esc(right)}: {right_names}")
        detail = f" {'. '.join(sides)}." if sides else ""
        items.append(
            f"<li>{_esc(left)} and {_esc(right)} differ by {only_left} and {only_right} "
            f"certificates.{detail}</li>"
        )
    if not items:
        return ""
    return f"<ul>{''.join(items)}</ul>\n"


def _gap_certs(rows: object) -> str:
    if not isinstance(rows, list):
        return ""
    links: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        sha = row.get("sha256")
        raw_subject = row.get("subject")
        subject = raw_subject if isinstance(raw_subject, str) else ""
        if not isinstance(sha, str) or len(sha) != 64:
            continue
        label = _gap_label(subject) or sha[:16]
        links.append(
            f'<a class="cert" href="/cas/cert/{sha}" title="{_esc(subject)}">{_esc(label)}</a>'
        )
    return ", ".join(links)


def _close_pair(item: Mapping[str, Any]) -> bool:
    """The other operator includes at least nine tenths of the smaller list."""
    shared = item.get("shared")
    smaller = item.get("smaller")
    if isinstance(shared, bool) or not isinstance(shared, int):
        return False
    if isinstance(smaller, bool) or not isinstance(smaller, int) or smaller <= 0:
        return False
    return shared * 10 >= smaller * 9


def _fanout_within(within: object) -> str:
    if not isinstance(within, Mapping):
        return ""
    items = [
        *_within_added(within.get("added")),
        *_within_both(within.get("both")),
        *_within_sides(within.get("sides")),
    ]
    if not items:
        return ""
    return (
        "<h3>Where one operator's lists differ</h3>\n"
        "<p>Each line is two captured lists of one operator. A difference of at most "
        "13 certificates is named. The same certificates are gathered once when several "
        "lists of that operator differ by them.</p>\n"
        f"<ul>{''.join(items)}</ul>\n"
    )


def _within_added(rows: object) -> list[str]:
    if not isinstance(rows, list):
        return []
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        operator = row.get("operator")
        added = row.get("added")
        if not isinstance(operator, str):
            continue
        if isinstance(added, bool) or not isinstance(added, int) or added < 1:
            continue
        outer = _logs_label(row.get("outer"), row.get("inner"))
        inner = _logs_label(row.get("inner"), row.get("outer"))
        if not outer or not inner:
            continue
        verb = "include" if _plural_label(outer) else "includes"
        noun = "certificate" if added == 1 else "certificates"
        names = _gap_certs(row.get("certificates"))
        detail = f": {names}" if names else ""
        items.append(
            f"<li>{_esc(operator)}: {_esc(outer)} {verb} every certificate in "
            f"{_esc(inner)} and {added} more {noun}{detail}.</li>"
        )
    return items


def _within_both(rows: object) -> list[str]:
    if not isinstance(rows, list):
        return []
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        operator = row.get("operator")
        only_left = row.get("only_left")
        only_right = row.get("only_right")
        if not isinstance(operator, str):
            continue
        if isinstance(only_left, bool) or not isinstance(only_left, int) or only_left < 1:
            continue
        if isinstance(only_right, bool) or not isinstance(only_right, int) or only_right < 1:
            continue
        left = _logs_label(row.get("left"), row.get("right"))
        right = _logs_label(row.get("right"), row.get("left"))
        if not left or not right:
            continue
        left_names = _gap_certs(row.get("left_only"))
        right_names = _gap_certs(row.get("right_only"))
        sides = []
        if left_names:
            sides.append(f"{_esc(left)}: {left_names}")
        if right_names:
            sides.append(f"{_esc(right)}: {right_names}")
        detail = f" {'. '.join(sides)}." if sides else ""
        items.append(
            f"<li>{_esc(operator)}: {_esc(left)} and {_esc(right)} differ by "
            f"{only_left} and {only_right} certificates.{detail}</li>"
        )
    return items


def _within_sides(rows: object) -> list[str]:
    if not isinstance(rows, list):
        return []
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        operator = row.get("operator")
        if not isinstance(operator, str):
            continue
        holders = _holder_phrase(row.get("holders"), row.get("others"))
        verb = "include" if _plural_label(holders) else "includes"
        names = _gap_certs(row.get("certificates"))
        others = _within_others(row.get("others"), row.get("holders"))
        if not holders or not names:
            continue
        listed = row.get("certificates")
        count = len(listed) if isinstance(listed, list) else 0
        noun = "certificate" if count == 1 else "certificates"
        further = f" {others}." if others else ""
        items.append(
            f"<li>{_esc(operator)}: {_esc(holders)} {verb} {count} {noun} ({names}).{further}</li>"
        )
    return items


def _holder_phrase(holders: object, others: object) -> str:
    if not isinstance(holders, list):
        return ""
    if not isinstance(others, list):
        others = []
    other_logs = [row.get("logs") for row in others if isinstance(row, Mapping)]
    labels = [_logs_label(logs, *other_logs) for logs in holders]
    return "; ".join(label for label in labels if label)


def _within_others(rows: object, holders: object = None) -> str:
    if not isinstance(rows, list):
        return ""
    holder_logs = holders if isinstance(holders, list) else []
    parts: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        label = _logs_label(row.get("logs"), *holder_logs)
        extra = row.get("extra")
        if not label or isinstance(extra, bool) or not isinstance(extra, int):
            continue
        noun = "certificate" if extra == 1 else "certificates"
        parts.append(f"{label} has {extra} further {noun}")
    return ". ".join(parts)


def _label_list(groups: object, *, keep_year: bool = False) -> str:
    if not isinstance(groups, list):
        return ""
    labels = [_group_label(logs, keep_year=keep_year) for logs in groups]
    return "; ".join(label for label in labels if label)


def _fanout_cohorts(cohorts: object) -> str:
    if not isinstance(cohorts, Mapping):
        return ""
    items = [*_cohort_named(cohorts.get("named")), *_cohort_counted(cohorts.get("counted"))]
    if not items:
        return ""
    return (
        "<h3>Included by two or three operators</h3>\n"
        "<p>These certificates are included by exactly two operators, or exactly three. "
        "A set of at most twelve is named. A longer set names the organizations that "
        "appear most often.</p>\n"
        f"<ul>{''.join(items)}</ul>\n"
    )


def _cohort_named(rows: object) -> list[str]:
    if not isinstance(rows, list):
        return []
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        operators = _operator_phrase(row.get("operators"))
        count = row.get("certificates")
        if not operators or isinstance(count, bool) or not isinstance(count, int) or count < 1:
            continue
        noun = "certificate" if count == 1 else "certificates"
        names = _gap_certs(row.get("named"))
        detail = f": {names}" if names else ""
        items.append(
            f"<li>{operators} include {count} {noun} and no further operator includes "
            f"them{detail}.</li>"
        )
    return items


def _cohort_counted(rows: object) -> list[str]:
    if not isinstance(rows, list):
        return []
    items: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        operators = _operator_phrase(row.get("operators"))
        count = row.get("certificates")
        if not operators or isinstance(count, bool) or not isinstance(count, int) or count < 1:
            continue
        organizations = _cohort_orgs(row.get("organizations"))
        detail = f" Organizations named most often: {organizations}." if organizations else ""
        items.append(
            f"<li>{operators} include {count} certificates and no further operator includes "
            f"them.{detail}</li>"
        )
    return items


def _operator_phrase(names: object) -> str:
    if not isinstance(names, list):
        return ""
    labels = [_esc(name) for name in names if isinstance(name, str) and name]
    if len(labels) == 2:
        return f"{labels[0]} and {labels[1]}"
    if len(labels) == 3:
        return f"{labels[0]}, {labels[1]}, and {labels[2]}"
    return ""


def _cohort_orgs(rows: object) -> str:
    if not isinstance(rows, list):
        return ""
    parts: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        name = row.get("organization")
        count = row.get("certificates")
        if not isinstance(name, str) or not name:
            continue
        if isinstance(count, bool) or not isinstance(count, int):
            continue
        parts.append(f"{_esc(name)} ({count})")
    return ", ".join(parts)


def _fanout_pairs(pairs: list[Any]) -> str:
    rows: list[str] = []
    hidden = 0
    for item in pairs:
        if not isinstance(item, Mapping):
            continue
        left = item.get("left")
        right = item.get("right")
        if not isinstance(left, str) or not isinstance(right, str):
            continue
        if not _close_pair(item):
            hidden += 1
            continue
        rows.append(
            "<tr>"
            f"<td>{_esc(left)}</td>"
            f"<td>{_esc(right)}</td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, left=left, right=right, set="shared"))}">'
            f"{_esc(item.get('shared'))}</a></td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, left=left, right=right, set="only-left"))}">'
            f"{_esc(item.get('only_left'))}</a></td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, left=left, right=right, set="only-right"))}">'
            f"{_esc(item.get('only_right'))}</a></td>"
            f'<td class="num">{_esc(item.get("shared"))} of {_esc(item.get("smaller"))}</td>'
            "</tr>"
        )
    if not rows and hidden == 0:
        return ""
    note = (
        f"<p>{hidden} other pairs include a smaller share of the smaller list.</p>\n"
        if hidden
        else ""
    )
    if not rows:
        return note
    return (
        "<h3>Across two operators</h3>\n"
        "<table><thead><tr><th>Operator</th><th>Operator</th>"
        '<th class="num">On both</th><th class="num">Only the first</th>'
        '<th class="num">Only the second</th><th class="num">Of the smaller list</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>\n"
        f"{note}"
    )


def _matrix_summary(summary: object, query: Mapping[str, str]) -> str:
    if not isinstance(summary, Mapping):
        return ""
    values: list[Any] = [
        summary.get(key)
        for key in ("logs", "operators", "certificates", "two_operators", "one_operator")
    ]
    if any(isinstance(value, bool) or not isinstance(value, int) for value in values):
        return ""
    logs, operators, certificates, two, one = values

    def link(set_name: str, value: int) -> str:
        href = _cas_href(query, set=set_name, operator="")
        return f'<a href="{_esc(href)}">{value}</a>'

    return (
        "<dl>\n"
        f"<dt>Operators</dt><dd>{operators}</dd>\n"
        f"<dt>Logs with a captured list</dt><dd>{logs}</dd>\n"
        f"<dt>Distinct certificates</dt><dd>{link('', certificates)}</dd>\n"
        f"<dt>Named by two or more operators</dt><dd>{link('two-operators', two)}</dd>\n"
        f"<dt>Named by one operator</dt><dd>{link('one-operator', one)}</dd>\n"
        "</dl>\n"
    )


_YEAR_TAIL = re.compile(r"(?:20\d\dh\d[a-z]?|20\d\d)$")
_SHARD = re.compile(r"h\d[a-z]?$")


def _list_stem(slug: str) -> str:
    text = _YEAR_TAIL.sub("", slug).rstrip("-")
    if "-" in text:
        text = text.rsplit("-", 1)[-1]
    return text or slug


def _group_label(logs: object, *, keep_year: bool = False) -> str:
    if not isinstance(logs, list):
        return ""
    stems: list[str] = []
    counts: dict[str, int] = {}
    for slug in logs:
        if not isinstance(slug, str) or slug == "":
            continue
        stem = _list_year(slug) if keep_year else _list_stem(slug)
        if stem not in counts:
            stems.append(stem)
        counts[stem] = counts.get(stem, 0) + 1
    parts = [f"{counts[stem]} {stem}" if counts[stem] > 1 else stem for stem in stems]
    return ", ".join(parts)


def _list_year(slug: str) -> str:
    """Stem with the year kept, so sphinx2026 and sphinx2027 stay distinct."""
    text = slug.rsplit("-", 1)[-1] if "-" in slug else slug
    text = _SHARD.sub("", text)
    return text or slug


def _plural_label(label: str) -> bool:
    return label[:1].isdigit() or ", " in label or "; " in label


def _slug_tail(slug: str) -> str:
    return slug.rsplit("-", 1)[-1] if "-" in slug else slug


def _logs_label(logs: object, *others: object) -> str:
    """Year stems, or the half-year slug when one year sits on both sides."""
    if not isinstance(logs, list):
        return ""
    mine = {_list_year(slug) for slug in logs if isinstance(slug, str) and slug}
    overlap = False
    for other in others:
        if not isinstance(other, list):
            continue
        theirs = {_list_year(slug) for slug in other if isinstance(slug, str) and slug}
        if mine & theirs:
            overlap = True
            break
    if overlap:
        return ", ".join(_slug_tail(slug) for slug in logs if isinstance(slug, str) and slug)
    return _group_label(logs, keep_year=True)


def _same_sets(fanout: object, operator: str) -> str:
    if operator == "" or not isinstance(fanout, Mapping):
        return ""
    groups = fanout.get("groups")
    pairs = fanout.get("group_pairs")
    if not isinstance(groups, list):
        return ""
    mine = [
        item for item in groups if isinstance(item, Mapping) and item.get("operator") == operator
    ]
    if not mine:
        return ""
    labels = {str(item.get("slug")): _group_label(item.get("logs")) for item in mine}
    rows: list[str] = []
    for item in sorted(
        mine, key=lambda row: (-int(row.get("certificates") or 0), str(row.get("slug")))
    ):
        slug = item.get("slug")
        logs = item.get("logs")
        if not isinstance(slug, str) or not isinstance(logs, list):
            continue
        count = item.get("certificates")
        label = labels.get(slug, slug)
        rows.append(
            "<tr>"
            f"<td>{_esc(label)}</td>"
            f'<td class="num">{len(logs)}</td>'
            f'<td class="num"><a href="{_esc(_cas_href({}, operator=operator, log=slug))}">'
            f"{_esc(count)}</a></td>"
            f"<td>{_esc(', '.join(str(name) for name in logs))}</td>"
            "</tr>"
        )
    pair_rows = _same_set_pairs(pairs, operator, labels)
    intro = (
        "<p>Logs in one row carry the same certificates. "
        "Where one row includes every certificate in another, the smaller list sits inside the larger one.</p>\n"
    )
    return (
        f"<h2>Same lists</h2>\n{intro}"
        '<table><thead><tr><th>Lists</th><th class="num">Logs</th>'
        '<th class="num">Certificates</th><th>Log names</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>\n{pair_rows}"
    )


def _same_set_pairs(pairs: object, operator: str, labels: Mapping[str, str]) -> str:
    if not isinstance(pairs, list):
        return ""
    rows: list[str] = []
    for item in pairs:
        if not isinstance(item, Mapping) or item.get("operator") != operator:
            continue
        left = item.get("left")
        right = item.get("right")
        if not isinstance(left, str) or not isinstance(right, str):
            continue
        only_left = item.get("only_left")
        only_right = item.get("only_right")
        note = ""
        if only_right == 0:
            note = (
                f"{labels.get(left, left)} includes every certificate in {labels.get(right, right)}"
            )
        elif only_left == 0:
            note = (
                f"{labels.get(right, right)} includes every certificate in {labels.get(left, left)}"
            )
        rows.append(
            "<tr>"
            f"<td>{_esc(labels.get(left, left))}</td>"
            f"<td>{_esc(labels.get(right, right))}</td>"
            f'<td class="num">{_esc(item.get("shared"))}</td>'
            f"<td>{_lone_cell(item, 'left')}</td>"
            f"<td>{_lone_cell(item, 'right')}</td>"
            f"<td>{_esc(note)}</td>"
            "</tr>"
        )
    if not rows:
        return ""
    return (
        '<table><thead><tr><th>Lists</th><th>Lists</th><th class="num">On both</th>'
        "<th>Only the first</th><th>Only the second</th><th></th></tr></thead>"
        f"<tbody>{''.join(rows)}</tbody></table>\n"
    )


def _lone_cell(item: Mapping[str, Any], side: str) -> str:
    count = item.get(f"only_{side}")
    subject = item.get(f"only_{side}_subject")
    sha = item.get(f"only_{side}_sha256")
    name = _common_name(subject) if isinstance(subject, str) else ""
    shown = str(count if isinstance(count, int) and not isinstance(count, bool) else 0)
    if name:
        shown = f"{shown}, {name}"
    if isinstance(sha, str) and len(sha) == 64:
        return f'<a class="cert" href="/cas/cert/{sha}" title="{_esc(subject)}">{_esc(shown)}</a>'
    return _esc(shown)


def _gap_label(subject: str) -> str:
    for part in subject.split(","):
        piece = part.strip()
        if piece.startswith("CN="):
            return piece[3:]
    return subject


def _common_name(subject: str) -> str:
    if subject.startswith("CN="):
        return subject[3:].split(",", 1)[0]
    return ""


def _log_table(fanout: object, operator: str, query: Mapping[str, str]) -> str:
    if operator == "" or not isinstance(fanout, Mapping):
        return ""
    logs = fanout.get("logs")
    operators = fanout.get("operators")
    if not isinstance(logs, list):
        return ""
    union = 0
    if isinstance(operators, list):
        for item in operators:
            if isinstance(item, Mapping) and item.get("name") == operator:
                certificates = item.get("certificates")
                if isinstance(certificates, int) and not isinstance(certificates, bool):
                    union = certificates
    chosen = query.get("log", "")
    ranked = [
        item
        for item in logs
        if isinstance(item, Mapping)
        and item.get("operator") == operator
        and isinstance(item.get("slug"), str)
    ]
    ranked.sort(key=lambda item: (-int(item.get("certificates") or 0), str(item.get("slug"))))
    rows: list[str] = []
    for item in ranked:
        slug = str(item["slug"])
        count = item.get("certificates")
        if isinstance(count, bool) or not isinstance(count, int):
            count = 0
        omitted = union - count if union >= count else 0
        description = item.get("description") if isinstance(item.get("description"), str) else ""
        mark = " (showing)" if slug == chosen else ""
        rows.append(
            "<tr>"
            f'<td><a href="{_esc(_cas_href({}, operator=operator, log=slug))}" title="{_esc(description)}">'
            f"{_esc(slug)}</a>{_esc(mark)}</td>"
            f"<td>{_esc(item.get('state'))}</td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, operator=operator, log=slug))}">'
            f"{count}</a></td>"
            f'<td class="num"><a href="{_esc(_cas_href({}, operator=operator, log=slug, set="off-log"))}">'
            f"{omitted}</a></td>"
            "</tr>"
        )
    if not rows:
        return ""
    note = ""
    if chosen:
        back = _cas_href(query, log="", set="")
        note = f'<p><a href="{_esc(back)}">All of {_esc(operator)}</a></p>\n'
    return (
        f"<h2>{_esc(operator)} lists</h2>\n"
        "<p>Each row is one captured list. The certificate count opens the certificates "
        "that list includes. The other column opens certificates from this operator that "
        "this captured list does not include.</p>\n"
        f"{note}"
        "<table><thead><tr><th>Log</th><th>State</th>"
        '<th class="num">Certificates</th>'
        '<th class="num">Other certificates from this operator</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>\n"
    )


def _matrix_form(query: Mapping[str, str], operator: str) -> str:
    chosen = query.get("set", "")
    options = [
        ("", "Every certificate"),
        ("one-operator", "Named by one operator"),
        ("two-operators", "Named by two or more operators"),
    ]
    if operator and chosen == "every-list":
        options.append(("every-list", f"On every {operator} list"))
    if operator and chosen == "one-list":
        options.append(("one-list", f"On one {operator} list"))
    if operator and chosen == "some-lists":
        options.append(("some-lists", f"On some {operator} lists"))
    if operator and chosen == "only-operator":
        options.append(("only-operator", f"Only {operator}"))
    depth = query.get("depth", "")
    if operator and chosen == "depth" and depth.isdigit():
        options.append(("depth", f"On {depth} {operator} lists"))
    pattern = query.get("pattern", "")
    if operator and chosen == "pattern" and pattern:
        options.append(("pattern", "On this set of lists"))
    left = query.get("left", "")
    right = query.get("right", "")
    if left and right and chosen == "shared":
        options.append(("shared", f"On both {left} and {right}"))
    if left and right and chosen == "only-left":
        options.append(("only-left", f"Only {left}"))
    if left and right and chosen == "only-right":
        options.append(("only-right", f"Only {right}"))
    log_name = query.get("log", "")
    if log_name and chosen in {"", "on-log"}:
        options.append(("on-log", f"On {log_name}"))
        if chosen == "":
            chosen = "on-log"
    if log_name and chosen == "off-log":
        options.append(("off-log", f"Other {operator} certificates"))
    rendered = []
    for value, label in options:
        selected = " selected" if value == chosen else ""
        rendered.append(f'<option value="{_esc(value)}"{selected}>{label}</option>')
    hidden = ""
    if operator:
        hidden += f'<input type="hidden" name="operator" value="{_esc(operator)}">\n'
    if log_name:
        hidden += f'<input type="hidden" name="log" value="{_esc(log_name)}">\n'
    if operator and chosen == "depth" and depth.isdigit():
        hidden += f'<input type="hidden" name="depth" value="{_esc(depth)}">\n'
    if operator and chosen == "pattern" and pattern:
        hidden += f'<input type="hidden" name="pattern" value="{_esc(pattern)}">\n'
    if left and right and chosen in {"shared", "only-left", "only-right"}:
        hidden += f'<input type="hidden" name="left" value="{_esc(left)}">\n'
        hidden += f'<input type="hidden" name="right" value="{_esc(right)}">\n'
    return (
        '<form method="get" action="/cas">\n'
        f"{hidden}"
        "<label>Subject or fingerprint"
        f'<input type="text" name="q" value="{_esc(query.get("q", ""))}"></label>\n'
        f'<label>Which rows<select name="set">{"".join(rendered)}</select></label>\n'
        '<p><button type="submit">Filter</button></p>\n'
        "</form>\n"
    )


def _operator_links(operators: list[Any], query: Mapping[str, str], log_columns: str) -> str:
    parts: list[str] = []
    for item in operators:
        if not isinstance(item, Mapping):
            continue
        name = item.get("name")
        count = item.get("logs")
        if not isinstance(name, str):
            continue
        label = (
            f"{name} ({count})" if isinstance(count, int) and not isinstance(count, bool) else name
        )
        if name == log_columns:
            parts.append(_esc(label))
            continue
        href = _cas_href(query, operator=name)
        parts.append(f'<a href="{_esc(href)}">{_esc(label)}</a>')
    if not parts:
        return ""
    note = ""
    if log_columns:
        back = _cas_href(query, operator="")
        note = (
            f"<p>Columns are the logs of {_esc(log_columns)}. "
            f'<a href="{_esc(back)}">All operators</a></p>\n'
        )
    return note + '<p class="operators">' + " ".join(parts) + "</p>\n"


def _matrix_table(
    operators: list[Any],
    logs: list[Any],
    rows: list[Mapping[str, Any]],
    total: int,
    log_columns: str,
    query: Mapping[str, str],
) -> str:
    if log_columns:
        columns = [
            log for log in logs if isinstance(log, Mapping) and log.get("operator") == log_columns
        ]
        head = "".join(_log_heading(log) for log in columns)
        intro = (
            "<p>Each column is one captured list. Yes means that list includes the certificate. "
            "No means that captured list does not include the certificate.</p>\n"
        )
    else:
        columns = [item for item in operators if isinstance(item, Mapping)]
        head = "".join(_operator_heading(item, query) for item in columns)
        intro = (
            "<p>Each column is an operator. The number is how many of that operator's captured "
            "lists include the certificate. Zero means none of that operator's captured lists "
            "include it. Open a number to see the logs.</p>\n"
        )
    body = [_matrix_row(row, columns, bool(log_columns)) for row in rows]
    body = [row for row in body if row]
    shown = (
        f"<p>Showing {len(body)} of {total}.</p>\n"
        if len(body) != total
        else f"<p>{total} certificates.</p>\n"
    )
    if not body:
        return intro + shown + "<p>No certificate in this view matches.</p>\n"
    return (
        intro
        + shown
        + '<div class="matrix-wrap">\n<table class="matrix"><thead><tr>'
        + "<th>Certificate</th><th>Operators</th><th>Logs</th>"
        + head
        + "</tr></thead><tbody>\n"
        + "".join(body)
        + "</tbody></table>\n</div>\n"
    )


def _operator_heading(operator: Mapping[str, Any], query: Mapping[str, str]) -> str:
    name = operator.get("name")
    if not isinstance(name, str):
        return ""
    count = operator.get("logs")
    title = (
        f"{count} captured lists"
        if isinstance(count, int) and not isinstance(count, bool)
        else name
    )
    href = _cas_href(query, operator=name)
    return f'<th><a href="{_esc(href)}" title="{_esc(title)}">{_esc(name)}</a></th>'


def _log_heading(log: Mapping[str, Any]) -> str:
    slug = log.get("slug") if isinstance(log.get("slug"), str) and log.get("slug") else ""
    if not slug:
        raw_log_id = log.get("log_id")
        log_id = raw_log_id if isinstance(raw_log_id, str) else ""
        slug = log_id[:12]
    description = log.get("description") if isinstance(log.get("description"), str) else ""
    state = log.get("state") if isinstance(log.get("state"), str) else ""
    title = " ".join(part for part in (description, state) if part)
    return f'<th title="{_esc(title)}">{_esc(slug)}</th>'


def _matrix_row(row: Mapping[str, Any], columns: list[Any], by_log: bool) -> str:
    sha = row.get("sha256")
    if not isinstance(sha, str) or len(sha) != 64:
        return ""
    subject = row.get("subject") if isinstance(row.get("subject"), str) else ""
    label = subject or sha[:16]
    cert = (
        f'<a class="cert" href="/cas/cert/{sha}" title="{_esc(subject or sha)}">{_esc(label)}</a>'
    )
    detail = f'<a href="/cas/roots/{sha}">logs</a>'
    cells: list[str] = []
    if by_log:
        listed = {item for item in row.get("listed", ()) if isinstance(item, int)}
        for log in columns:
            if not isinstance(log, Mapping):
                continue
            index = log.get("i")
            included = isinstance(index, int) and not isinstance(index, bool) and index in listed
            cells.append(_mark_cell(f"/cas/roots/{sha}", included))
    else:
        by_operator = row.get("by_operator")
        if not isinstance(by_operator, Mapping):
            by_operator = {}
        for operator in columns:
            if not isinstance(operator, Mapping):
                continue
            name = operator.get("name")
            count = by_operator.get(name, 0) if isinstance(name, str) else 0
            if isinstance(count, bool) or not isinstance(count, int):
                count = 0
            total = operator.get("logs")
            if count == 0:
                title = "none of this operator's captured lists include the certificate"
            elif isinstance(total, int) and not isinstance(total, bool):
                title = (
                    f"{count} of {total} captured lists from this operator include the certificate"
                )
            else:
                title = f"{count} captured lists from this operator include the certificate"
            href = f"/cas/roots/{sha}"
            if isinstance(name, str):
                href = f"{href}#{_operator_anchor(name)}"
            cls = "num zero" if count == 0 else "num"
            cells.append(
                f'<td class="{cls}"><a href="{_esc(href)}" title="{_esc(title)}">{count}</a></td>'
            )
    return (
        "<tr>"
        f"<td>{cert} {detail}</td>"
        f'<td class="num">{_esc(row.get("operators"))}</td>'
        f'<td class="num">{_esc(row.get("logs"))}</td>'
        f"{''.join(cells)}</tr>\n"
    )


def _mark_cell(href: str, included: bool) -> str:
    word = "yes" if included else "no"
    title = (
        "this captured list includes the certificate"
        if included
        else "this captured list does not include the certificate"
    )
    cls = "num" if included else "num zero"
    return f'<td class="{cls}"><a href="{_esc(href)}" title="{_esc(title)}">{word}</a></td>'


def _root_detail(document: Mapping[str, Any], path: str = "") -> str:
    raw_sha = document.get("sha256")
    sha = raw_sha if isinstance(raw_sha, str) else ""
    raw_subject = document.get("subject")
    subject = raw_subject if isinstance(raw_subject, str) else ""
    heading = subject or sha or "Root across logs"
    ops = document.get("operators_including")
    logs = document.get("logs_including")
    counts = ""
    if (
        isinstance(ops, int)
        and isinstance(logs, int)
        and not isinstance(ops, bool)
        and not isinstance(logs, bool)
    ):
        counts = f"<p>Named by {ops} operators, on {logs} captured lists.</p>\n"
    sections: list[str] = []
    operators = document.get("operators")
    if isinstance(operators, list):
        for operator in operators:
            if isinstance(operator, Mapping):
                sections.append(_operator_section(operator))
    cert = _viewer("sheet", f"/cas/cert/{sha}") if len(sha) == 64 else ""
    follow = _pin_form(_root_pin(document), f"/cas/roots/{sha}" if len(sha) == 64 else "/cas")
    pinned = (
        '<p class="saved">Pinned. A match of the attributes you chose is kept.</p>\n'
        if "pinned=1" in path
        else ""
    )
    return (
        f"<h1>{_esc(heading)}</h1>\n{pinned}"
        f'<p class="mono">{_esc(sha)}</p>\n'
        '<p><a href="/cas">All roots</a></p>\n'
        f"{follow}{cert}{counts}"
        "<p>Yes means that captured list includes this certificate. "
        "No means that captured list does not include this certificate. "
        "Operators are the log-list operator names. Two logs of one operator are one operator.</p>\n"
        f"{''.join(sections)}"
    )


def _operator_section(operator: Mapping[str, Any]) -> str:
    name = operator.get("name")
    logs = operator.get("logs")
    if not isinstance(name, str) or not isinstance(logs, list):
        return ""
    including = operator.get("including")
    count = including if isinstance(including, int) and not isinstance(including, bool) else 0
    rows: list[str] = []
    for log in logs:
        if not isinstance(log, Mapping):
            continue
        included = log.get("included") is True
        cls = "num" if included else "num zero"
        rows.append(
            "<tr>"
            f"<td>{_esc(log.get('slug'))}</td>"
            f"<td>{_esc(log.get('description'))}</td>"
            f"<td>{_esc(log.get('state'))}</td>"
            f'<td class="{cls}">{"yes" if included else "no"}</td>'
            "</tr>"
        )
    return (
        f'<h2 id="{_esc(_operator_anchor(name))}">{_esc(name)}</h2>\n'
        f"<p>{count} of {len(logs)} captured lists include this certificate.</p>\n"
        "<table><thead><tr><th>Log</th><th>Description</th><th>State</th>"
        '<th class="num">Included</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table>\n"
    )


def _operator_anchor(name: str) -> str:
    chars: list[str] = []
    for char in name.casefold():
        chars.append(char if char.isascii() and char.isalnum() else "-")
    slug = "".join(chars).strip("-")
    while "--" in slug:
        slug = slug.replace("--", "-")
    return "op-" + (slug or "operator")


def _cas_query(path: str) -> dict[str, str]:
    if "?" not in path:
        return {}
    return dict(parse_qsl(path.split("?", 1)[1], keep_blank_values=False))


def _cas_href(query: Mapping[str, str], **updates: str) -> str:
    params = {
        key: value
        for key, value in query.items()
        if value and key in {"q", "set", "operator", "left", "right", "log", "depth", "pattern"}
    }
    for key, value in updates.items():
        if value:
            params[key] = value
        else:
            params.pop(key, None)
    if not params:
        return "/cas"
    return "/cas?" + urlencode(params)


def _ca_tree(document: Mapping[str, Any]) -> str:
    tree = _ca_nodes(document.get("roots"), 0)
    if not tree:
        tree = "<p>This tree has no nodes.</p>\n"
    limits = document.get("limits")
    limit_html = ""
    if isinstance(limits, list):
        items = "".join(f"<li>{_esc(line)}</li>" for line in limits if isinstance(line, str))
        if items:
            limit_html = f'<ul class="limit">{items}</ul>\n'
    return (
        "<h1>CA tree</h1>\n"
        "<p>A root here is a CA whose issuer was not in the stored chains. "
        "It is not a trust anchor.</p>\n"
        f"{_root_list_note(document)}"
        "<p>The tree is the stored chains only. This page does not check a signature. "
        "With script, each certificate is a node. A node decodes that certificate, and a count "
        "opens the certificates under it. The common name or the distinguished name is the label, "
        "and a filter keeps the matches.</p>\n"
        "<noscript><p>Without script, a certificate link is the raw bytes.</p></noscript>\n"
        f'<p class="meta">Grade {_esc(document.get("grade"))}.</p>\n'
        f'<div class="split-tree">\n{tree}{limit_html}</div>\n'
        '<div id="tree-app" hidden></div>\n'
        f"{_viewer('drawer')}"
    )


def _ca_nodes(nodes: object, depth: int) -> str:
    if not isinstance(nodes, list) or depth > 64:
        return ""
    items: list[str] = []
    for node in nodes:
        if isinstance(node, Mapping):
            rendered = _ca_node(node, depth)
            if rendered:
                items.append(f"<li>{rendered}</li>\n")
    if not items:
        return ""
    return f'<ul class="tree">\n{"".join(items)}</ul>\n'


def _ca_node(node: Mapping[str, Any], depth: int) -> str:
    spki = node.get("spki_sha256")
    shown = spki if isinstance(spki, str) else ""
    certificates = node.get("certificates")
    count = len(certificates) if isinstance(certificates, list) else 0
    noun = "certificate" if count == 1 else "certificates"
    parts = [
        f'<span class="mono" title="{_esc(shown)}">{_esc(shown[:16])}</span>',
        f' <span class="meta">{count} {noun}</span>',
    ]
    if isinstance(certificates, list):
        for sha in certificates:
            if not isinstance(sha, str) or len(sha) != 64:
                continue
            parts.append(
                f'<a class="cert" href="/cas/cert/{_esc(sha)}">'
                f"<span>Certificate</span>"
                f'<span class="mono" title="{_esc(sha)}">{_esc(sha[:16])}</span>'
                "</a>"
            )
            listed = _root_log_count(node, sha)
            if listed is not None:
                parts.append(f' <span class="flag">{_esc(_root_log_label(listed))}</span>')
    if node.get("cycle") is True:
        parts.append(' <span class="flag">cycle</span>')
    if node.get("parent_outside") is True:
        notes = _outside_notes(node.get("outside_parents"))
        if notes:
            parts.extend(notes)
        else:
            parts.append(
                "<p>A chain named an issuer and this store does not hold that CA "
                "as a catalogued certificate.</p>"
            )
    children = node.get("children")
    if isinstance(children, list) and depth < 64:
        items: list[str] = []
        for edge in children:
            if not isinstance(edge, Mapping):
                continue
            child = edge.get("node")
            if not isinstance(child, Mapping):
                continue
            kind = edge.get("kind")
            label = kind if isinstance(kind, str) else ""
            items.append(
                f'<li><span class="edge">{_esc(label)}</span>{_ca_node(child, depth + 1)}</li>\n'
            )
        if items:
            parts.append(f'\n<ul class="tree">\n{"".join(items)}</ul>\n')
    elif isinstance(children, list) and children:
        parts.append(' <span class="flag">cycle</span>')
    return "".join(parts)


def _agreement(document: Mapping[str, Any]) -> str:
    raw = document.get("root_agreement")
    if not isinstance(raw, Mapping):
        return ""
    logs = raw.get("logs")
    certificates = raw.get("certificates")
    corroborated = raw.get("corroborated")
    one_log = raw.get("one_log")
    if any(
        isinstance(value, bool) or not isinstance(value, int)
        for value in (logs, certificates, corroborated, one_log)
    ):
        return ""
    return (
        "<dl>\n"
        f"<dt>Logs with a captured list</dt><dd>{logs}</dd>\n"
        f"<dt>Distinct certificates</dt><dd>{certificates}</dd>\n"
        f"<dt>Corroborated, two or more logs</dt><dd>{corroborated}</dd>\n"
        f"<dt>Named by one log</dt><dd>{one_log}</dd>\n"
        "</dl>\n"
    )


def _root_list_note(document: Mapping[str, Any]) -> str:
    raw = document.get("root_lists")
    if not isinstance(raw, Mapping):
        return ""
    corroborated = raw.get("corroborated")
    one_log = raw.get("one_log")
    none_named = raw.get("no_list")
    if any(
        isinstance(value, bool) or not isinstance(value, int)
        for value in (corroborated, one_log, none_named)
    ):
        return ""
    return (
        "<p>Each chain that ended on a certificate is marked with how many captured "
        "get-roots lists include that certificate. "
        f"{corroborated} corroborated across two or more logs. "
        f"{one_log} named by one log. "
        f"{none_named} on no captured list. "
        "One log is not enough. Two logs of one operator are one operator. "
        "The log roots page counts operators. The lists are unsigned.</p>\n"
    )


def _root_log_count(node: Mapping[str, Any], sha: str) -> int | None:
    rows = node.get("root_logs")
    if not isinstance(rows, list):
        return None
    for item in rows:
        if isinstance(item, Mapping) and item.get("sha256") == sha:
            count = item.get("logs")
            if isinstance(count, int) and not isinstance(count, bool) and count >= 0:
                return count
    return None


def _root_log_label(count: int) -> str:
    if count >= 2:
        return f"{count} logs"
    if count == 1:
        return "one log"
    return "no captured list"


def _outside_notes(outside: object) -> list[str]:
    if not isinstance(outside, list):
        return []
    notes: list[str] = []
    for item in outside:
        if not isinstance(item, Mapping):
            continue
        parent = item.get("spki_sha256")
        if not isinstance(parent, str) or parent == "":
            continue
        kind = item.get("kind")
        label = kind if isinstance(kind, str) else ""
        notes.append(
            "<p>Issuer "
            f'<code class="mono" title="{_esc(parent)}">{_esc(parent[:16])}</code> '
            f"is outside this tree ({_esc(label)}). "
            "A chain named that issuer and this store does not hold that CA "
            "as a catalogued certificate.</p>"
        )
    return notes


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
        '<header class="banner">\n'
        '<div class="banner-row">\n'
        '<a class="mark" href="/">certledger</a>\n'
        "<nav>\n"
        '<a href="/">Home</a>\n'
        '<a href="/keys">Key reuse</a>\n'
        '<a href="/reissue">Reissuance</a>\n'
        '<a href="/wall">Poor issuance</a>\n'
        '<a href="/searches">Searches</a>\n'
        '<a href="/cas">Log roots</a>\n'
        '<a href="/cas/tree">CA tree</a>\n'
        '<a href="/aggregates">Counts</a>\n'
        '<a href="/status">Index status</a>\n'
        '<a href="/filter/subordinate-ca">Subordinate CAs</a>\n'
        '<a href="/filter/code-signing">Code signing</a>\n'
        '<a href="/admin">Retention</a>\n'
        '<a href="/admin/status">Operator status</a>\n'
        "</nav>\n"
        "</div>\n"
        "</header>"
    )


def _searches(document: Mapping[str, Any]) -> str:
    names = document.get("names")
    rows = names if isinstance(names, list) else []
    items = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        items.append(
            "<tr>"
            f"<td>{_esc(row.get('name'))}</td>"
            f'<td class="num">{_esc(row.get("requests"))}</td>'
            f'<td class="num">{_esc(row.get("hits"))}</td>'
            f'<td class="num">{_esc(row.get("misses"))}</td>'
            "</tr>"
        )
    return (
        "<h1>Searches</h1>\n"
        f"<p>A name asked for {_esc(document.get('min_requests'))} times is kept for "
        f"{_esc(document.get('keep_days'))} days when a later pass sees it in the stored prefix. "
        '<a href="/searches/rescan">Rescan the stored prefix</a>.</p>\n'
        '<table><thead><tr><th>Name</th><th class="num">Requests</th>'
        '<th class="num">Hits</th><th class="num">Misses</th></tr></thead>'
        f"<tbody>{''.join(items)}</tbody></table>\n"
        '<p class="limit">Stored prefix only. One path. A name with no leaf here stays on the list.</p>'
    )


def _rescan(document: Mapping[str, Any]) -> str:
    kept = document.get("kept")
    pending = document.get("pending")
    kept_rows = kept if isinstance(kept, list) else []
    pending_rows = pending if isinstance(pending, list) else []
    have = []
    for row in kept_rows:
        if not isinstance(row, Mapping):
            continue
        leaves = row.get("leaves")
        links = []
        if isinstance(leaves, list):
            for leaf in leaves:
                if not isinstance(leaf, Mapping):
                    continue
                href = f"/leaf/{leaf.get('log_slug')}/{leaf.get('leaf_index')}"
                links.append(
                    f'<a class="mono" href="{_esc(href)}">{_esc(leaf.get("leaf_index"))}</a>'
                )
        have.append(f"<li>{_esc(row.get('name'))}: {', '.join(links)}</li>")
    waiting = []
    for row in pending_rows:
        if isinstance(row, Mapping):
            waiting.append(
                f"<li>{_esc(row.get('name'))} ({_esc(row.get('requests'))} requests)</li>"
            )
    return (
        "<h1>Search rescan</h1>\n"
        "<p>Leaves in the stored prefix for names that were asked for often enough to keep.</p>\n"
        f"<ul>{''.join(have)}</ul>\n"
        "<p>Names still without a leaf in this index:</p>\n"
        f"<ul>{''.join(waiting)}</ul>\n"
        '<p class="limit">Stored prefix only. One path. This pass does not fetch a log.</p>'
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
        names = row.get("names")
        sample = (
            ", ".join(name for name in names if isinstance(name, str))
            if isinstance(names, list)
            else ""
        )
        items.append(
            "<tr>"
            f'<td class="mono keep"><a href="{_esc(href)}">{_esc(row.get("prefix"))}</a></td>'
            f'<td class="num">{_esc(row.get("identities"))}</td>'
            f'<td class="num">{_esc(row.get("unshared_names"))}</td>'
            f'<td class="num">{_esc(row.get("shared_names"))}</td>'
            f"<td>{_esc(sample)}</td>"
            "</tr>"
        )
    note = ""
    if document.get("truncated"):
        note = f"<p>Showing {len(items)} reused keys.</p>\n"
    return (
        "<h1>Key reuse</h1>\n"
        f"<p>{_esc(document.get('distinct_keys'))} distinct subject public keys. "
        f"{_esc(document.get('reused_keys'))} of them are on more than one certificate "
        f"({_esc(document.get('reused_identities'))} certificates). "
        f"{_esc(document.get('different_names'))} of those keys have a DNS name on one "
        "certificate that is not on every certificate of that key. "
        f"{_esc(document.get('same_certificate_in_several_logs'))} keys are one certificate "
        "copied into more than one log.</p>\n"
        "<p>The interesting reuse is the name that is not on every certificate. "
        "A renewal that keeps the same names is the other count. "
        "The names are DNS subject alternative names.</p>\n"
        f"<p>The link is the first {_esc(document.get('prefix_bytes'))} bytes of the SHA-256 "
        "of the subject public key. "
        f"Prefix collisions in this index: {_esc(document.get('prefix_collisions'))}.</p>\n"
        f"{note}"
        '<table><thead><tr><th>Prefix</th><th class="num">Certificates</th>'
        '<th class="num">Names on some certificates</th>'
        '<th class="num">Names on every certificate</th><th>Examples</th>'
        "</tr></thead>"
        f"<tbody>{''.join(items)}</tbody></table>\n"
        f"{_root_key_table(document.get('root_keys'))}"
        '<p class="limit">Stored prefix only. One path. A key that appears once is not a verdict, '
        "and this page does not say a certificate is missing from a log.</p>\n"
        f"{_viewer('drawer')}"
    )


def _root_key_table(rows: object) -> str:
    if not isinstance(rows, list) or not rows:
        return ""
    body: list[str] = []
    for row in rows:
        if not isinstance(row, Mapping):
            continue
        digest = row.get("subject_spki_sha256")
        certificates = row.get("certificates")
        if not isinstance(digest, str) or not isinstance(certificates, list):
            continue
        subjects: list[str] = []
        for certificate in certificates:
            if not isinstance(certificate, Mapping):
                continue
            sha = certificate.get("sha256")
            subject = certificate.get("subject")
            if not isinstance(sha, str) or len(sha) != 64:
                continue
            label = subject if isinstance(subject, str) and subject else sha[:16]
            subjects.append(
                f'<div><a class="cert" href="/cas/cert/{sha}" title="{_esc(subject)}">{_esc(label)}</a></div>'
            )
        if len(subjects) < 2:
            continue
        body.append(
            "<tr>"
            f'<td class="mono"><a href="/spki/{_esc(digest)}">{_esc(digest[:16])}</a></td>'
            f"<td>{''.join(subjects)}</td>"
            "</tr>"
        )
    if not body:
        return ""
    return (
        "<h2>Same key, different subject</h2>\n"
        "<p>These accepted-root certificates share a subject public key and differ in "
        "subject. A key whose certificates carry one subject is left off this list.</p>\n"
        "<table><thead><tr><th>Key</th><th>Subjects</th></tr></thead>"
        f"<tbody>{''.join(body)}</tbody></table>\n"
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
        '<p><a href="/admin/status">Index status</a></p>\n'
        "<p>This is the local store policy. A lookup pointer is kept for every certificate the crawl reads. "
        "A rule below chooses what else is kept: the certificate, the certificate for a number of days, "
        "or a sample of certificates. The strongest match wins. A domain set to a lookup pointer does not "
        "weaken a class set to keep the certificate.</p>\n"
        f"{saved}{error_html}{decision_html}"
        '<form method="post" action="/admin" autocomplete="off">\n'
        "<h2>What to keep</h2>\n"
        "<p>Subordinate CAs and self-issued CAs are kept as bytes with no day limit. "
        "An entry the reader cannot frame uses the Unreadable entry row. "
        "The budget is the cap on that sample, newest bytes first. "
        "A submission a log does not append is not an entry, so this store has no bytes for it.</p>\n"
        "<p><label>Unreadable sample budget, GiB "
        + _number(
            "opaque_budget_gib",
            policy.get("opaque_budget_gib"),
            "64",
            "Unreadable sample budget, GiB",
        )
        + "</label></p>\n"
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
        + "<h2>Issuer watches</h2>\n"
        "<p>A watch keeps certificates whose issuer is that key, for as long as the rule says. "
        "The value is the SHA-256 of the issuer subject public key, 64 lowercase hex characters.</p>\n"
        + _rule_table(
            ("Issuer SPKI", "Keep", "Days", "Sample %"),
            [
                (
                    _text(f"issuer.{row['index']}.spki", str(row["spki"]), "Issuer SPKI"),
                    _keep_select(f"issuer.{row['index']}.keep", str(row["keep"]), unset=True),
                    _number(
                        f"issuer.{row['index']}.keep_days",
                        row["keep_days"],
                        "36500",
                        "Issuer days",
                    ),
                    _number(
                        f"issuer.{row['index']}.sample_percent",
                        row["sample_percent"],
                        "100",
                        "Issuer sample percent",
                    ),
                )
                for row in rows["issuers"]
            ],
        )
        + _pin_table(rows.get("pins"))
        + '<button type="submit">Save</button>\n</form>\n'
        + _check_form()
        + limit_html
        + '<p class="limit">This page does not say a certificate is missing from a log.</p>'
    )


def _ops_admin(document: Mapping[str, Any]) -> str:
    status = document.get("status")
    if not isinstance(status, Mapping):
        return "<p>This path has no page.</p>"
    saved = (
        '<p class="saved">Saved. Stored certificates were left in place.</p>\n'
        if document.get("saved")
        else ""
    )
    note = status.get("note") if isinstance(status.get("note"), str) else ""
    return (
        "<h1>Index status</h1>\n"
        f"<p>{_esc(PAUSE_SENTENCE)}</p>\n"
        "<p>Every log is incomplete, this is one stored prefix, "
        "and a pause does not stop a crawl.</p>\n"
        f"{_status_heading(status.get('counts'), status.get('state'))}"
        f"{_role_section(status.get('counts'))}"
        f"{saved}{_error_list(document.get('errors'))}"
        '<form method="post" action="/admin/status" autocomplete="off">\n'
        '<p><label>Note <input type="text" name="note" maxlength="256" '
        f'value="{_esc(note)}"></label></p>\n'
        f"{_ops_logs(status.get('logs'))}"
        '<button type="submit">Save</button>\n</form>\n'
    )


def _index_status(document: Mapping[str, Any]) -> str:
    return (
        "<h1>Index status</h1>\n"
        "<p>This is the stored prefix on one path and does not say a certificate "
        "is missing from a log.</p>\n"
        f"{_status_heading(document.get('counts'), document.get('state'))}"
        f"{_index_logs(document.get('logs'))}"
        f"{_role_section(document.get('counts'))}"
        f"{_tld_section(document.get('counts'))}"
    )


def _status_heading(counts: object, state: object) -> str:
    leaves: object = 0
    grade: object = "unbuilt"
    if isinstance(counts, Mapping):
        leaves = counts.get("leaves")
        grade = counts.get("grade")
    return f"<p>{_esc(leaves)} leaves. Grade {_esc(grade)}. Coverage state {_esc(state)}.</p>\n"


def _ops_logs(logs: object) -> str:
    rows: list[tuple[str, ...]] = []
    if isinstance(logs, list):
        for item in logs:
            if not isinstance(item, Mapping):
                continue
            slug = item.get("slug")
            if not isinstance(slug, str) or slug == "":
                continue
            name = _esc(slug)
            checked = " checked" if item.get("paused") is True else ""
            rows.append(
                (
                    name,
                    _esc(item.get("kind")),
                    _esc(item.get("stored_through")),
                    _esc(item.get("tree_size")),
                    (
                        f'<input type="checkbox" name="log.{name}.paused" value="1"'
                        f'{checked} aria-label="{name} paused">'
                    ),
                    (
                        f'<input type="text" name="log.{name}.note" maxlength="256" '
                        f'value="{_esc(item.get("note"))}" aria-label="{name} note">'
                    ),
                )
            )
    return _simple_table(("Slug", "Kind", "Stored through", "Tree size", "Paused", "Note"), rows)


def _index_logs(logs: object) -> str:
    rows: list[tuple[str, ...]] = []
    if isinstance(logs, list):
        for item in logs:
            if not isinstance(item, Mapping):
                continue
            rows.append(
                (
                    _esc(item.get("slug")),
                    _esc(item.get("kind")),
                    _esc(item.get("stored_through")),
                    _esc(item.get("tree_size")),
                    "false",
                )
            )
    return _simple_table(("Slug", "Kind", "Stored through", "Tree size", "Complete"), rows)


def _role_section(counts: object) -> str:
    if not isinstance(counts, Mapping):
        return ""
    bucket = counts.get("by_issuer_role")
    if not isinstance(bucket, Mapping):
        return ""
    raw = bucket.get("rows")
    if not isinstance(raw, list) or not raw:
        return ""
    rows: list[tuple[str, ...]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        rows.append((_esc(item.get("role")), _esc(item.get("issuers")), _esc(item.get("leaves"))))
    if not rows:
        return ""
    return "<h2>Issuer roles</h2>\n" + _simple_table(("Role", "Issuers", "Leaves"), rows)


def _tld_section(counts: object) -> str:
    if not isinstance(counts, Mapping):
        return ""
    raw = counts.get("by_tld")
    rows: list[tuple[str, ...]] = []
    if isinstance(raw, list):
        for item in raw:
            if not isinstance(item, Mapping):
                continue
            rows.append((_esc(item.get("tld")), _esc(item.get("leaves"))))
    truncated = (
        "<p>Further labels are not listed.</p>\n" if counts.get("tld_truncated") is True else ""
    )
    if not rows and not truncated:
        return ""
    table = _simple_table(("Label", "Leaves"), rows) if rows else ""
    return "<h2>Last labels</h2>\n" + table + truncated


def _error_list(errors: object) -> str:
    if not isinstance(errors, list) or not errors:
        return ""
    items = "".join(f"<li>{_esc(item)}</li>" for item in errors)
    return f'<ul class="errors">{items}</ul>\n'


def _simple_table(headers: tuple[str, ...], rows: list[tuple[str, ...]]) -> str:
    head = "".join(f"<th>{_esc(header)}</th>" for header in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>\n"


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
    if source == "demand":
        return "Matched a name people asked for."
    if source == "issuer":
        return f"Matched issuer {value}."
    if source == "pin":
        return f"Matched pin {value}."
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
        "<p>Issuer is the SHA-256 of the issuer subject public key.</p>\n"
        '<p><label>Subject common name <input type="text" name="name"></label> '
        '<label>Subject alternative names <input type="text" name="san"></label> '
        '<label>Purpose <input type="text" name="eku"></label> '
        '<label>Issuer <input type="text" name="issuer" spellcheck="false" '
        'autocomplete="off"></label></p>\n'
        "<p>"
        '<label><input type="checkbox" name="subordinate-ca" value="1"> Subordinate CA</label> '
        '<label><input type="checkbox" name="self-issued-ca" value="1"> Self-issued CA</label> '
        '<label><input type="checkbox" name="code-signing" value="1"> Code signing</label> '
        '<label><input type="checkbox" name="precert-signing" value="1"> Precertificate signing</label> '
        '<label><input type="checkbox" name="opaque" value="1"> Unreadable entry</label>'
        "</p>\n"
        '<button type="submit">Check</button>\n</form>\n'
    )


def _rule_table(headers: tuple[str, ...], rows: list[tuple[str, str, str, str]]) -> str:
    head = "".join(f"<th>{_esc(header)}</th>" for header in headers)
    body = "".join("<tr>" + "".join(f"<td>{cell}</td>" for cell in row) + "</tr>" for row in rows)
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>\n"


def _pin_table(pins: object) -> str:
    if not isinstance(pins, list) or not pins:
        return (
            "<h2>Pins</h2>\n"
            "<p>A pin is added from a certificate. It follows the attributes checked there: "
            "the certificate, its subject, its key, certificates that key issues, the same "
            "issuer, or its DNS names.</p>\n"
        )
    body = []
    for row in pins:
        if not isinstance(row, Mapping):
            continue
        index = row.get("index")
        if isinstance(index, bool) or not isinstance(index, int):
            continue
        body.append(
            "<tr>"
            f'<td>{_pin_hidden(index, row)}{_esc(row.get("label"))}<div class="meta">{_esc(_pin_follows(row))}</div></td>'
            f"<td>{_keep_select(f'pin.{index}.keep', str(row.get('keep') or ''), unset=True)}</td>"
            f"<td>{_number(f'pin.{index}.keep_days', row.get('keep_days'), '36500', 'Pin days')}</td>"
            "<td>"
            + _number(
                f"pin.{index}.sample_percent",
                row.get("sample_percent"),
                "100",
                "Pin sample percent",
            )
            + "</td></tr>"
        )
    return (
        "<h2>Pins</h2>\n"
        "<p>No rule drops the pin. A pin follows any attribute it still lists.</p>\n"
        + _rule_table(("Pin", "Keep", "Days", "Sample %"), []).replace(
            "<tbody></tbody>", f"<tbody>{''.join(body)}</tbody>"
        )
    )


def _pin_hidden(index: int, row: Mapping[str, Any]) -> str:
    fields = (
        "label",
        "identity",
        "sha256",
        "subject_cn",
        "subject_spki",
        "descendants",
        "issuer",
    )
    hidden = []
    for field in fields:
        value = row.get(field)
        shown = value if isinstance(value, str) else ""
        hidden.append(f'<input type="hidden" name="pin.{index}.{field}" value="{_esc(shown)}">')
    names = row.get("names")
    joined = ""
    if isinstance(names, list):
        joined = ",".join(name for name in names if isinstance(name, str))
    hidden.append(f'<input type="hidden" name="pin.{index}.names" value="{_esc(joined)}">')
    return "".join(hidden)


def _pin_follows(row: Mapping[str, Any]) -> str:
    parts: list[str] = []
    if row.get("identity") or row.get("sha256"):
        parts.append("this certificate")
    subject = row.get("subject_cn")
    if isinstance(subject, str) and subject:
        parts.append(f"subject {subject}")
    if row.get("subject_spki"):
        parts.append("this key")
    if row.get("descendants"):
        parts.append("certificates this key issues")
    if row.get("issuer"):
        parts.append("same issuer")
    names = row.get("names")
    if isinstance(names, list) and names:
        parts.append(", ".join(name for name in names if isinstance(name, str)))
    return "; ".join(parts)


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


def _viewer(kind: str, open_path: str = "") -> str:
    """The certificate pane. A sheet is the page. A drawer stays closed until a certificate is chosen."""
    script = '<script src="/viewer/certificate.js" defer></script>\n'
    if kind == "sheet" and open_path:
        return (
            f'<div id="certificate-app" class="sheet" data-open="{_esc(open_path)}"></div>\n'
            f"{script}"
        )
    if kind == "drawer":
        return (
            '<button type="button" id="certificate-scrim" hidden></button>\n'
            '<div id="certificate-app" class="drawer" hidden></div>\n'
            f"{script}"
        )
    return ""


def _digest(value: object) -> str:
    """A short hash with the full value on the title, or the text when it is not a hash."""
    if not isinstance(value, str) or value == "":
        return ""
    if len(value) == 64 and all(character in "0123456789abcdef" for character in value):
        return f'<span class="mono" title="{_esc(value)}">{_esc(value[:16])}</span>'
    return _esc(value)


def _esc(value: object) -> str:
    if value is None:
        return ""
    return escape(str(value), quote=True)


_CSS = """
:root { color-scheme: light; }
*, *::before, *::after { box-sizing: border-box; }
html { background: #f3efe4; }
body {
  margin: 0;
  background: #f3efe4;
  color: #1c1915;
  font: 16px/1.55 system-ui, sans-serif;
}
.banner { background: #1c1915; color: #f3efe4; }
.banner-row {
  max-width: 70rem;
  margin: 0 auto;
  padding: 0.75rem 1.75rem;
  display: flex;
  flex-wrap: wrap;
  align-items: baseline;
  column-gap: 1.75rem;
  row-gap: 0.35rem;
}
.mark {
  color: #f3efe4;
  text-decoration: none;
  white-space: nowrap;
  font-family: Georgia, Palatino, "Iowan Old Style", serif;
  font-size: 0.82rem;
  letter-spacing: 0.18em;
}
nav { display: flex; flex-wrap: wrap; gap: 0.3rem 1.05rem; }
nav a {
  color: #f3efe4;
  text-decoration: none;
  white-space: nowrap;
  font-size: 0.94rem;
  line-height: 1.7;
}
.mark:hover, nav a:hover { text-decoration: underline; }
main { max-width: 70rem; margin: 0 auto; padding: 2.15rem 1.75rem 3.75rem; }
h1, h2, h3 {
  font-family: Georgia, Palatino, "Iowan Old Style", serif;
  font-weight: normal;
  letter-spacing: 0;
}
h1 { font-size: 2rem; line-height: 1.2; margin: 0 0 0.7rem; }
h2 { font-size: 1.32rem; line-height: 1.25; margin: 1.7rem 0 0.45rem; }
h3 { font-size: 1.05rem; line-height: 1.3; margin: 1.2rem 0 0.35rem; }
p { margin: 0.55rem 0 0.85rem; }
main a { color: #1c1915; text-underline-offset: 0.14em; }
dl {
  display: grid;
  grid-template-columns: minmax(8rem, 12rem) 1fr;
  gap: 0.4rem 1.25rem;
  margin: 0.8rem 0 0;
}
dt {
  font-variant: small-caps;
  letter-spacing: 0.06em;
  font-size: 0.78rem;
  padding-top: 0.22rem;
}
dd { margin: 0; overflow-wrap: anywhere; }
.mono {
  font-family: ui-monospace, "Cascadia Mono", "Segoe UI Mono", Consolas, monospace;
  font-size: 0.9em;
  overflow-wrap: anywhere;
}
pre.x509-text, pre.asn1 {
  font-family: ui-monospace, "Cascadia Mono", "Segoe UI Mono", Consolas, monospace;
  font-size: 0.82rem;
  line-height: 1.35;
  white-space: pre-wrap;
  overflow-wrap: anywhere;
  background: #f4f0e6;
  padding: 0.8rem 1rem;
  max-height: 28rem;
  overflow: auto;
}
.flag {
  display: inline-block;
  border: 1px solid #1c1915;
  border-radius: 999px;
  padding: 0.04rem 0.55rem;
  margin: 0 0.4rem 0.25rem 0;
  font-size: 0.75rem;
  letter-spacing: 0.04em;
  line-height: 1.5;
}
.flags { margin: 0.15rem 0 0.85rem; }
.meta { color: #5c564c; font-size: 0.92rem; }
.limit {
  color: #5c564c;
  font-size: 0.92rem;
  margin-top: 1.85rem;
  padding-top: 0.75rem;
  border-top: 1px solid #d9d0c1;
}
.limit + .limit { margin-top: 0.7rem; border-top: 0; padding-top: 0; }
ul { padding-left: 1.15rem; }
li { margin: 0.28rem 0; }
ul.index { list-style: none; margin: 0.4rem 0 0; padding: 0; max-width: 24rem; }
ul.index li { margin: 0; border-top: 1px solid #d9d0c1; }
ul.index li:last-child { border-bottom: 1px solid #d9d0c1; }
ul.index a { display: block; padding: 0.48rem 0; text-decoration: none; }
ul.index a:hover { text-decoration: underline; }
ul.tree {
  list-style: none;
  margin: 0.2rem 0 0.55rem;
  padding-left: 0.75rem;
  border-left: 1px solid #d9d0c1;
}
a.cert {
  display: flex;
  justify-content: space-between;
  gap: 0.6rem;
  text-decoration: none;
  padding: 0.16rem 0.35rem;
  margin: 0.12rem 0;
  border: 1px solid transparent;
}
a.cert:hover, a.cert.is-open { background: #fff; border-color: #1c1915; }
body:has(#tree-app:not([hidden])) .split-tree { display: none; }
.graph { overflow: auto; }
.graph-canvas { display: block; }
.graph .modes { margin-bottom: 0.6rem; }
#certificate-scrim {
  position: fixed;
  inset: 0;
  z-index: 25;
  margin: 0;
  padding: 0;
  border: 0;
  background: rgba(28, 25, 21, 0.35);
  cursor: pointer;
}
#certificate-scrim[hidden] { display: none; }
#certificate-app.drawer { display: none; }
#certificate-app.drawer.is-open {
  display: block;
  position: fixed;
  z-index: 30;
  top: 0;
  right: 0;
  width: min(42rem, 100vw);
  height: 100vh;
  overflow: auto;
  background: #fffcf7;
  border-left: 1px solid #1c1915;
  box-shadow: -16px 0 40px rgba(28, 25, 21, 0.16);
  padding: 0.45rem 1.15rem 2rem;
}
#certificate-app.sheet {
  background: #fffcf7;
  border: 1px solid #d9d0c1;
  padding: 0.2rem 1.15rem 0.4rem;
  margin: 0.4rem 0 1.4rem;
}
.drawer-bar {
  display: flex;
  justify-content: flex-end;
  position: sticky;
  top: 0;
  z-index: 1;
  background: #fffcf7;
  padding: 0.35rem 0 0.15rem;
}
.drawer-bar button {
  margin: 0;
  padding: 0.22rem 0.7rem;
  font-size: 0.85rem;
  background: transparent;
  color: #1c1915;
}
.tree-tools label { display: block; margin: 0 0 0.45rem; }
.tree-tools input[type="text"] { margin-top: 0.2rem; }
.tree-tools .modes { display: flex; flex-wrap: wrap; gap: 0.35rem; }
.tree-tools .modes button {
  margin: 0;
  padding: 0.28rem 0.6rem;
  font-size: 0.82rem;
  background: transparent;
  color: #1c1915;
}
.tree-tools .modes button[aria-pressed="true"] { background: #1c1915; color: #f3efe4; }
.node-name { margin: 0.45rem 0 0; }
#tree-app { background: transparent; border: 0; padding: 0; }
.inspector h2 { margin: 0 0 0.3rem; font-size: 1.45rem; }
.inspector h3 {
  font-family: Georgia, Palatino, "Iowan Old Style", serif;
  font-weight: normal;
  font-size: 1.05rem;
  margin: 1rem 0 0.25rem;
}
.inspector .pair { display: contents; }
.inspector button { margin: 0; }
.exports { display: flex; flex-wrap: wrap; gap: 0.4rem; margin: 0.7rem 0 0.35rem; }
.exports button { padding: 0.32rem 0.7rem; font-size: 0.85rem; }
.tabs {
  display: flex;
  gap: 0.15rem;
  border-bottom: 1px solid #1c1915;
  margin: 0.7rem 0 0.85rem;
}
.tabs button {
  background: transparent;
  color: #1c1915;
  border: 0;
  border-bottom: 2px solid transparent;
  padding: 0.4rem 0.8rem;
}
.tabs button[aria-selected="true"] { border-bottom-color: #1c1915; }
.inspector button.texty {
  background: transparent;
  color: #1c1915;
  border: 0;
  padding: 0 0.25rem;
  text-decoration: underline;
  text-underline-offset: 0.14em;
}
.certificate-error { color: #6f1d1d; }
.certificate-limit {
  color: #5c564c;
  font-size: 0.92rem;
  margin-top: 1.1rem;
  padding-top: 0.7rem;
  border-top: 1px solid #d9d0c1;
}
ul.extensions { list-style: none; margin: 0.3rem 0 0; padding: 0; }
ul.extensions li { border-top: 1px solid #d9d0c1; padding: 0.4rem 0; }
.edge {
  font-variant: small-caps;
  letter-spacing: 0.05em;
  font-size: 0.78rem;
  margin-right: 0.45rem;
}
table { border-collapse: collapse; width: 100%; margin: 0.45rem 0 1.2rem; }
th, td {
  text-align: left;
  padding: 0.45rem 0.7rem 0.45rem 0;
  border-bottom: 1px solid #d9d0c1;
  vertical-align: baseline;
  overflow-wrap: break-word;
}
th { white-space: nowrap; }
td.keep, th.keep { white-space: nowrap; overflow-wrap: normal; }
th {
  font-variant: small-caps;
  font-weight: 600;
  font-size: 0.76rem;
  letter-spacing: 0.06em;
  border-bottom-color: #1c1915;
  padding-bottom: 0.5rem;
}
th.num, td.num { text-align: right; font-variant-numeric: tabular-nums; }
main section { margin-top: 1.5rem; }
main section + section { border-top: 1px solid #d9d0c1; padding-top: 1.2rem; }
main section h2 { margin-top: 0; }
code { font-family: ui-monospace, "Cascadia Mono", "Segoe UI Mono", Consolas, monospace; font-size: 0.9em; }
form p { margin: 0.35rem 0; }
label { display: block; max-width: 36rem; margin: 0.7rem 0; }
input[type="text"], input[type="number"], select {
  display: block;
  width: 100%;
  margin-top: 0.28rem;
  font: inherit;
  color: #1c1915;
  background: #fffcf7;
  border: 1px solid #cfc6b6;
  border-radius: 0;
  padding: 0.4rem 0.5rem;
}
td input, td select { margin-top: 0; }
input[type="checkbox"] {
  width: auto;
  display: inline-block;
  margin: 0 0.4rem 0 0;
  accent-color: #1c1915;
  vertical-align: -0.08em;
}
button {
  font: inherit;
  background: #1c1915;
  color: #f3efe4;
  border: 1px solid #1c1915;
  border-radius: 0;
  padding: 0.45rem 1.05rem;
  margin: 0.85rem 0 1.35rem;
  cursor: pointer;
}
button:hover { background: #322c26; }
.errors { color: #6f1d1d; padding-left: 1.15rem; }
.saved { border-left: 3px solid #1c1915; padding: 0.15rem 0 0.15rem 0.75rem; margin: 0.8rem 0; }
a:focus-visible, button:focus-visible, input:focus-visible, select:focus-visible {
  outline: 2px solid #1c1915;
  outline-offset: 2px;
}
.banner a:focus-visible { outline-color: #f3efe4; }
body.wide .banner-row, body.wide main { max-width: none; }
p.operators { display: flex; flex-wrap: wrap; gap: 0.35rem 0.9rem; }
p.operators a { white-space: nowrap; }
.matrix-wrap {
  overflow: auto;
  max-height: 72vh;
  border-top: 1px solid #d9d0c1;
  border-bottom: 1px solid #d9d0c1;
  background: #fffcf7;
}
table.matrix { width: max-content; min-width: 100%; margin: 0; }
table.matrix th, table.matrix td { white-space: nowrap; overflow-wrap: normal; }
table.matrix thead th { position: sticky; top: 0; background: #f3efe4; z-index: 2; }
table.matrix th:first-child, table.matrix td:first-child {
  position: sticky;
  left: 0;
  z-index: 1;
  max-width: 28rem;
  overflow: hidden;
  text-overflow: ellipsis;
  background: #fffcf7;
}
table.matrix thead th:first-child { z-index: 3; background: #f3efe4; }
table.matrix td.zero, table.matrix td.zero a { color: #8a8175; }
@media (max-width: 52rem) {
  #certificate-app.drawer.is-open { width: 100vw; border-left: 0; }
}
@media (max-width: 40rem) {
  .banner-row, main { padding-left: 1.1rem; padding-right: 1.1rem; }
  h1 { font-size: 1.7rem; }
  dl { grid-template-columns: 1fr; gap: 0.12rem 0; }
  dd { margin-bottom: 0.55rem; }
}
"""
