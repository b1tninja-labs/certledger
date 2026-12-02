"""Operator controls for the loopback reader (`cl.ops-status`).

The file is `certledger.ops-status/1`. It stores a short note and per-log pause
records. Leaf counts are not stored. `status_document` computes them from the
coverage document and the aggregates document the caller passes.

A pause is a record. The harvest tools do not read this file. A pause does
not stop a crawl and does not delete stored bytes.

`POST /admin/status` is `application/x-www-form-urlencoded`. Any other content
type is refused. A missing file loads as empty controls.
"""

from __future__ import annotations

import json
import re
import unicodedata
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .errors import CertLedgerError
from .queryschema import forbidden_strings
from .retention import parse_form

SCHEMA = "certledger.ops-status/1"
INDEX_SCHEMA = "certledger.index-status/1"
AGGREGATE_SCHEMA = "certledger.query-aggregate/1"
FORM_TYPE = "application/x-www-form-urlencoded"
PAUSE_SENTENCE = "A pause does not stop a crawl and does not delete stored bytes."
MAX_NOTE = 256
MAX_LOGS = 1024
TLD_CAP = 20
COUNT_GRADES = frozenset(
    {"observed", "none-seen-partial", "not-in-stored-prefix", "refused", "unbuilt"}
)
_KINDS = frozenset({"entries", "tiles", "unknown"})
_COVERAGE_STATES = frozenset({"partial", "not-walked"})
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
_LOG_FIELD = re.compile(r"log\.([^.]+)\.(paused|note)\Z")

__all__ = [
    "AGGREGATE_SCHEMA",
    "FORM_TYPE",
    "INDEX_SCHEMA",
    "PAUSE_SENTENCE",
    "SCHEMA",
    "OpsStatusRejected",
    "configured_status_path",
    "controls_from_body",
    "index_document",
    "load_controls",
    "refused",
    "save_controls",
    "status_document",
]


class OpsStatusRejected(CertLedgerError):
    """The posted status was refused. Nothing was written."""

    def __init__(self, errors: list[str]) -> None:
        self.errors = list(errors)
        super().__init__(self.errors[0] if self.errors else "rejected")


def configured_status_path(status: Path | None, retention: Path | None) -> Path | None:
    """`ops-status.json` beside an explicit retention path.

    When `status` is set, that path wins. When `retention` is set and `status`
    is not, the file is `ops-status.json` in the retention file's directory.
    When neither is set, the result is None: the page still renders, and a
    post reports that no status file is configured.
    """
    if status is not None:
        return status
    if retention is None:
        return None
    return retention.parent / "ops-status.json"


def load_controls(path: Path | None) -> dict[str, Any]:
    """The stored controls. A missing file is an empty note and no logs."""
    if path is None or not path.is_file():
        return _empty()
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise OpsStatusRejected(["the status file could not be read"]) from exc
    parsed, errors = parse_controls(raw)
    if parsed is None:
        raise OpsStatusRejected(errors or ["the status file could not be read"])
    return parsed


def save_controls(path: Path, incoming: Mapping[str, Any]) -> dict[str, Any]:
    """Write the controls atomically. A rejected document leaves the file alone."""
    canonical, errors = parse_controls(incoming)
    if canonical is None:
        raise OpsStatusRejected(errors)
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(canonical, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(payload, encoding="utf-8")
    temporary.replace(path)
    return canonical


def controls_from_body(body: bytes, content_type: str | None) -> dict[str, Any]:
    """The admin form. Anything other than `FORM_TYPE` is refused.

    Fields are `note`, `log.<slug>.paused` and `log.<slug>.note`. A checkbox
    that is left off means the log is not paused. Unknown fields are dropped.
    """
    if not body:
        raise OpsStatusRejected(["the body is empty"])
    if content_type is None:
        raise OpsStatusRejected(["content type is a form"])
    kind = content_type.split(";", 1)[0].strip().casefold()
    if kind != FORM_TYPE:
        raise OpsStatusRejected(["content type is a form"])
    fields = parse_form(body)
    grouped: dict[str, dict[str, Any]] = {}
    for key, values in fields.items():
        matched = _LOG_FIELD.fullmatch(key)
        if matched is None:
            continue
        slug, part = matched.group(1), matched.group(2)
        value = values[0] if values else ""
        row = grouped.setdefault(slug, {"slug": slug, "paused": False, "note": ""})
        if part == "paused":
            row["paused"] = value == "1"
        else:
            row["note"] = value
    draft: dict[str, Any] = {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "note": _field(fields, "note"),
        "logs": [grouped[slug] for slug in sorted(grouped)],
    }
    canonical, errors = parse_controls(draft)
    if canonical is None:
        raise OpsStatusRejected(errors)
    return canonical


def status_document(
    controls: Mapping[str, Any] | None,
    coverage: object,
    aggregates: object,
) -> dict[str, Any]:
    """Controls merged with coverage and aggregates. The flag stays false.

    Each coverage log is copied with `complete` false. A control whose slug is
    not in coverage is kind `unknown`, with nothing stored. Counts come from
    `aggregates` when that document is `certledger.query-aggregate/1`.
    """
    state, rows = _coverage_logs(coverage)
    chosen = _control_map(controls)
    seen: set[str] = set()
    logs: list[dict[str, Any]] = []
    for row in rows:
        slug = str(row["slug"])
        seen.add(slug)
        paused, note = chosen.get(slug, (False, ""))
        logs.append({**row, "complete": False, "paused": paused, "note": _safe_text(note)})
    for slug in sorted(chosen):
        if slug in seen or _SLUG.fullmatch(slug) is None:
            continue
        paused, note = chosen[slug]
        logs.append(
            {
                "slug": slug,
                "kind": "unknown",
                "stored_through": 0,
                "tree_size": None,
                "complete": False,
                "paused": paused,
                "note": _safe_text(note),
            }
        )
    return {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "note": _safe_text(_note_of(controls)),
        "state": state,
        "limits": [PAUSE_SENTENCE],
        "logs": logs,
        "counts": _counts(aggregates, include_tld=False),
    }


def index_document(coverage: object, aggregates: object) -> dict[str, Any]:
    """The public index status. Pause records and operator notes stay off it.

    `complete` is false on every log. A cursor is a budget, not a tree hash,
    including when `stored_through` equals `tree_size`.
    """
    state, rows = _coverage_logs(coverage)
    logs = [
        {
            "slug": row["slug"],
            "kind": row["kind"],
            "stored_through": row["stored_through"],
            "tree_size": row["tree_size"],
            "complete": False,
        }
        for row in rows
    ]
    return {
        "schema": INDEX_SCHEMA,
        "may_claim_absent": False,
        "state": state,
        "logs": logs,
        "counts": _counts(aggregates, include_tld=True),
    }


def refused(errors: list[str]) -> dict[str, Any]:
    """A refusal. The grade is `refused` and the flag stays false."""
    safe = [
        item for item in errors if isinstance(item, str) and item and not forbidden_strings(item)
    ]
    if not safe:
        safe = ["the status was refused"]
    return {
        "schema": SCHEMA,
        "grade": "refused",
        "errors": safe,
        "limits": [PAUSE_SENTENCE],
        "may_claim_absent": False,
    }


def parse_controls(document: object) -> tuple[dict[str, Any] | None, list[str]]:
    """A canonical controls file, or the reasons `document` is not one."""
    errors: list[str] = []
    if not isinstance(document, Mapping):
        return None, ["a status file is an object"]
    if "schema" in document and document.get("schema") != SCHEMA:
        errors.append("schema is certledger.ops-status/1")
    if "may_claim_absent" in document and document.get("may_claim_absent") is not False:
        errors.append("the flag stays false")
    note = document.get("note", "")
    if not isinstance(note, str):
        errors.append("note is text")
        note = ""
    else:
        errors.extend(_note_errors(note, "note"))
    raw_logs = document.get("logs", [])
    logs: list[dict[str, Any]] = []
    if not isinstance(raw_logs, list):
        errors.append("logs is a list")
    elif len(raw_logs) > MAX_LOGS:
        errors.append(f"logs are limited to {MAX_LOGS}")
    else:
        seen: set[str] = set()
        for item in raw_logs:
            if not isinstance(item, Mapping):
                errors.append("a log is an object")
                continue
            slug = item.get("slug")
            if not isinstance(slug, str) or _SLUG.fullmatch(slug) is None:
                errors.append("slug is not a preserve directory name")
                continue
            if slug in seen:
                errors.append("duplicate slug")
                continue
            seen.add(slug)
            paused = item.get("paused", False)
            if not isinstance(paused, bool):
                errors.append("paused is true or false")
                continue
            log_note = item.get("note", "")
            if not isinstance(log_note, str):
                errors.append("log note is text")
                continue
            note_errors = _note_errors(log_note, "log note")
            if note_errors:
                errors.extend(note_errors)
                continue
            if not paused and log_note == "":
                continue
            logs.append({"slug": slug, "paused": paused, "note": log_note})
    if errors:
        return None, _unique(errors)
    logs.sort(key=lambda row: str(row["slug"]))
    return {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "note": note,
        "logs": logs,
    }, []


def _empty() -> dict[str, Any]:
    return {"schema": SCHEMA, "may_claim_absent": False, "note": "", "logs": []}


def _coverage_logs(coverage: object) -> tuple[str, list[dict[str, Any]]]:
    if not isinstance(coverage, Mapping):
        return "unbuilt", []
    raw_state = coverage.get("state")
    state = raw_state if isinstance(raw_state, str) and raw_state in _COVERAGE_STATES else "unbuilt"
    logs: list[dict[str, Any]] = []
    raw = coverage.get("logs")
    if isinstance(raw, list):
        for item in raw:
            row = _coverage_log(item)
            if row is not None:
                logs.append(row)
    return state, logs


def _coverage_log(item: object) -> dict[str, Any] | None:
    if not isinstance(item, Mapping):
        return None
    slug = item.get("log_slug")
    if not isinstance(slug, str) or slug == "":
        slug = item.get("slug")
    if not isinstance(slug, str) or slug == "":
        return None
    raw_kind = item.get("kind")
    kind = raw_kind if isinstance(raw_kind, str) and raw_kind in _KINDS else "unknown"
    return {
        "slug": slug,
        "kind": kind,
        "stored_through": _stored(item.get("stored_through")),
        "tree_size": _nonnegative(item.get("tree_size")),
        "complete": False,
    }


def _counts(aggregates: object, *, include_tld: bool) -> dict[str, Any]:
    if not isinstance(aggregates, Mapping) or aggregates.get("schema") != AGGREGATE_SCHEMA:
        return {"leaves": 0, "grade": "unbuilt"}
    leaves = _nonnegative(aggregates.get("leaves"))
    grade = aggregates.get("grade")
    counts: dict[str, Any] = {
        "leaves": 0 if leaves is None else leaves,
        "grade": grade if isinstance(grade, str) and grade in COUNT_GRADES else "unbuilt",
    }
    if "by_issuer_role" in aggregates:
        roles = _roles(aggregates.get("by_issuer_role"))
        if roles is not None:
            counts["by_issuer_role"] = roles
    if include_tld:
        rows, truncated = _tld_rows(aggregates.get("by_tld"))
        counts["by_tld"] = rows
        counts["tld_truncated"] = truncated
    if forbidden_strings(counts):
        return {"leaves": counts["leaves"], "grade": counts["grade"]}
    return counts


def _roles(value: object) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    raw = value.get("rows")
    if not isinstance(raw, list):
        return None
    copied: list[dict[str, Any]] = []
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        row: dict[str, Any] = {}
        for key, cell in item.items():
            if not isinstance(key, str):
                continue
            if isinstance(cell, str):
                if forbidden_strings(cell):
                    return None
                row[key] = cell
            elif isinstance(cell, int) and not isinstance(cell, bool):
                row[key] = cell
        if row:
            copied.append(row)
    return {"rows": copied}


def _tld_rows(value: object) -> tuple[list[dict[str, Any]], bool]:
    raw_rows: object = None
    truncated = False
    distinct: object = None
    if isinstance(value, Mapping):
        raw_rows = value.get("rows")
        truncated = value.get("truncated") is True
        distinct = value.get("distinct")
    built: list[tuple[int, str]] = []
    if isinstance(raw_rows, list):
        for item in raw_rows:
            if not isinstance(item, Mapping):
                continue
            label = item.get("tld")
            if not isinstance(label, str) or label == "" or forbidden_strings(label):
                continue
            leaves = _nonnegative(item.get("leaves"))
            built.append((0 if leaves is None else leaves, label))
    built.sort(key=lambda item: (-item[0], item[1]))
    if isinstance(distinct, int) and not isinstance(distinct, bool) and distinct > TLD_CAP:
        truncated = True
    if len(built) > TLD_CAP:
        truncated = True
    shown = [{"tld": label, "leaves": count} for count, label in built[:TLD_CAP]]
    return shown, truncated


def _control_map(controls: Mapping[str, Any] | None) -> dict[str, tuple[bool, str]]:
    found: dict[str, tuple[bool, str]] = {}
    if controls is None:
        return found
    raw = controls.get("logs")
    if not isinstance(raw, list):
        return found
    for item in raw:
        if not isinstance(item, Mapping):
            continue
        slug = item.get("slug")
        if not isinstance(slug, str):
            continue
        note = item.get("note")
        found[slug] = (item.get("paused") is True, note if isinstance(note, str) else "")
    return found


def _note_of(controls: Mapping[str, Any] | None) -> str:
    if controls is None:
        return ""
    note = controls.get("note")
    return note if isinstance(note, str) else ""


def _safe_text(value: str) -> str:
    if len(value) > MAX_NOTE or _has_control(value) or forbidden_strings(value):
        return ""
    return value


def _note_errors(text: str, label: str) -> list[str]:
    errors: list[str] = []
    if len(text) > MAX_NOTE:
        errors.append(f"{label} is longer than {MAX_NOTE} characters")
    if _has_control(text):
        errors.append(f"{label} contains a control character")
    if forbidden_strings(text):
        errors.append(f"{label} contains a forbidden phrase")
    return errors


def _has_control(text: str) -> bool:
    return any(unicodedata.category(character) in {"Cc", "Cf"} for character in text)


def _nonnegative(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _stored(value: object) -> int:
    parsed = _nonnegative(value)
    return 0 if parsed is None else parsed


def _field(fields: Mapping[str, list[str]], key: str) -> str:
    values = fields.get(key)
    if not values:
        return ""
    return values[0]


def _unique(errors: list[str]) -> list[str]:
    found: list[str] = []
    for item in errors:
        if item not in found:
            found.append(item)
    return found
