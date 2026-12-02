"""Names people asked the local reader for, and the leaves those names still have.

A search is counted when the reader answers it. A hit and a miss both count.
Three requests put the name on the retention budget: `decide` then keeps the
certificate bytes for 90 days when that name is on the certificate, unless a
stronger rule already does. The rescan reads the stored index again and lists
the leaves to keep, plus the names that still have no leaf here. It does not
fetch a log. A name with no leaf in this index is not a claim about the log.
"""

from __future__ import annotations

import datetime
import json
import sqlite3
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

from .hostevidence import normalise_host
from .queryschema import forbidden_strings
from .retention import canonical_domain, domain_matches

SCHEMA = "certledger.search-demand/1"
RESCAN_SCHEMA = "certledger.search-rescan/1"
MIN_REQUESTS = 3
KEEP_DAYS = 90
HIT_CAP = 50
LIMITS = ("stored prefix only", "single path")

__all__ = [
    "HIT_CAP",
    "KEEP_DAYS",
    "MIN_REQUESTS",
    "RESCAN_SCHEMA",
    "SCHEMA",
    "blank_summary",
    "budget_names",
    "record",
    "rescan",
    "summarize",
]

_LOCK = threading.Lock()


def record(path: Path, host: str, *, hit_count: int) -> None:
    """Count one answered name search. A host that does not canonicalise is ignored."""
    name = _host(host)
    if name is None:
        return
    with _LOCK:
        document = _load(path)
        row = document["names"].get(name)
        if not isinstance(row, dict):
            row = {"requests": 0, "misses": 0, "hits": 0, "last_utc": ""}
        row["requests"] = int(row.get("requests") or 0) + 1
        if hit_count > 0:
            row["hits"] = int(row.get("hits") or 0) + 1
        else:
            row["misses"] = int(row.get("misses") or 0) + 1
        row["last_utc"] = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        document["names"][name] = row
        _write(path, document)


def blank_summary() -> dict[str, Any]:
    """The list before any name has been asked for."""
    return _document([])


def summarize(path: Path) -> dict[str, Any]:
    """The names asked for, most-requested first. A missing file is an empty list."""
    with _LOCK:
        document = _load(path)
    rows = _rows(document)
    return _document(rows)


def budget_names(path: Path, *, min_requests: int = MIN_REQUESTS) -> tuple[str, ...]:
    """Names requested often enough to keep their certificate bytes."""
    with _LOCK:
        document = _load(path)
    return tuple(row["name"] for row in _rows(document) if int(row["requests"]) >= min_requests)


def rescan(connection: sqlite3.Connection, path: Path) -> dict[str, Any]:
    """Leaves in this index for the budget names, and the budget names with no leaf.

    Read-only. The caller keeps the bytes for `kept` and leaves `pending` for a
    later harvest. Nothing here opens a network connection.
    """
    names = budget_names(path)
    kept: list[dict[str, Any]] = []
    pending: list[dict[str, Any]] = []
    with _LOCK:
        demand = _load(path)
    for name in names:
        found = connection.execute(
            "SELECT log_slug, leaf_index FROM names WHERE name = ? ORDER BY log_slug, leaf_index",
            (name,),
        ).fetchall()
        leaves = [
            {"log_slug": str(row["log_slug"]), "leaf_index": int(row["leaf_index"])}
            for row in found[:HIT_CAP]
        ]
        stats = demand["names"].get(name)
        requests = int(stats["requests"]) if isinstance(stats, dict) else 0
        misses = int(stats["misses"]) if isinstance(stats, dict) else 0
        if leaves:
            kept.append(
                {
                    "name": name,
                    "requests": requests,
                    "leaves": leaves,
                    "truncated": len(found) > HIT_CAP,
                }
            )
        else:
            pending.append({"name": name, "requests": requests, "misses": misses})
    document = {
        "schema": RESCAN_SCHEMA,
        "kept": kept,
        "pending": pending,
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }
    if forbidden_strings(document):
        raise ValueError("a string value contains a forbidden phrase")
    return document


def demand_matches(hosts: Sequence[str], names: Sequence[str]) -> str | None:
    """The budget name that matches one of `hosts`, or None."""
    for name in names:
        if any(domain_matches(name, host) for host in hosts):
            return name
    return None


def _host(host: str) -> str | None:
    reference, _reason = normalise_host(host)
    if reference is None:
        return None
    return canonical_domain(reference)


def _document(rows: list[dict[str, Any]]) -> dict[str, Any]:
    document = {
        "schema": SCHEMA,
        "min_requests": MIN_REQUESTS,
        "keep_days": KEEP_DAYS,
        "names": rows[:HIT_CAP],
        "truncated": len(rows) > HIT_CAP,
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }
    if forbidden_strings(document):
        raise ValueError("a string value contains a forbidden phrase")
    return document


def _rows(document: Mapping[str, Any]) -> list[dict[str, Any]]:
    raw = document.get("names")
    if not isinstance(raw, dict):
        return []
    rows: list[dict[str, Any]] = []
    for name, stats in raw.items():
        if not isinstance(name, str) or not isinstance(stats, dict):
            continue
        rows.append(
            {
                "name": name,
                "requests": int(stats.get("requests") or 0),
                "misses": int(stats.get("misses") or 0),
                "hits": int(stats.get("hits") or 0),
                "last_utc": str(stats.get("last_utc") or ""),
            }
        )
    rows.sort(key=lambda item: (-int(item["requests"]), -int(item["misses"]), str(item["name"])))
    return rows


def _load(path: Path) -> dict[str, Any]:
    if not path.is_file():
        return {"schema": SCHEMA, "names": {}}
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return {"schema": SCHEMA, "names": {}}
    if not isinstance(payload, dict) or not isinstance(payload.get("names"), dict):
        return {"schema": SCHEMA, "names": {}}
    return payload


def _write(path: Path, document: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(payload, encoding="utf-8")
    temporary.replace(path)
