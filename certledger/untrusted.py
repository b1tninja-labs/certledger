"""Untrusted roots: a stored chain ended on a certificate get-roots does not list.

A subordinate CA has an issuer edge. It signed certificates and it is not a root.
The certificate a chain ended on is the one the catalog records with an empty
`issuers` list. RFC 6962 §4.7 publishes the roots a log accepts as `get-roots`.
When that list does not include the certificate the chain ended on, the
certificate is an untrusted root. The suspicion is possible spam.

The list is unsigned. A row here is that comparison, not a decision that the
certificate is malicious and not a decision that the list is authentic.
"""

from __future__ import annotations

import base64
import binascii
import json
import re
from collections.abc import Mapping, Set
from pathlib import Path
from typing import Any

__all__ = [
    "KIND",
    "findings",
    "listed_from_captures",
    "load_listed_index",
    "untrusted_sha256s",
]

KIND = "untrusted-root"
_HEX64 = re.compile(r"[0-9a-f]{64}")


def listed_from_captures(captures: object) -> dict[str, frozenset[str]]:
    """log id to the certificate SHA-256 values in a parsed get-roots body.

    A capture that did not return a certificate array is omitted. An empty
    array is a list, and it stays an empty set. Two captures for one log are
    united.
    """
    if not isinstance(captures, list):
        return {}
    found: dict[str, set[str]] = {}
    for row in captures:
        if not isinstance(row, Mapping):
            continue
        if row.get("endpoint") != "get-roots" or row.get("http_status") != 200:
            continue
        if row.get("error"):
            continue
        log_id = _log_hex(row.get("log_id"))
        hashes = row.get("certificate_sha256")
        if log_id is None:
            continue
        if not isinstance(hashes, list):
            continue
        bucket = found.setdefault(log_id, set())
        for item in hashes:
            if isinstance(item, str) and _HEX64.fullmatch(item) is not None:
                bucket.add(item)
    return {log_id: frozenset(certs) for log_id, certs in found.items()}


def load_listed_index(path: Path) -> dict[str, frozenset[str]]:
    """Read `certificate_sha256` out of a `certledger.anchor-capture-index/1` file."""
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return {}
    if not isinstance(document, Mapping):
        return {}
    return listed_from_captures(document.get("captures"))


def findings(catalog: object, listed_by_log: Mapping[str, Set[str]]) -> list[dict[str, Any]]:
    """One row per chain-ending certificate a showing log's get-roots list omits.

    A log with no entry in `listed_by_log` was not judged. A subordinate, which
    has an issuer edge, is not a row. `also_listed_by` is how many other logs'
    lists include the same certificate.
    """
    if not isinstance(catalog, Mapping):
        return []
    cas = catalog.get("cas")
    if not isinstance(cas, list):
        return []
    rows: list[dict[str, Any]] = []
    for ca in cas:
        if not isinstance(ca, Mapping):
            continue
        issuers = ca.get("issuers")
        if not isinstance(issuers, list) or issuers:
            continue
        sha = ca.get("sha256")
        spki = ca.get("spki_sha256")
        if not isinstance(sha, str) or _HEX64.fullmatch(sha) is None:
            continue
        if not isinstance(spki, str) or _HEX64.fullmatch(spki) is None:
            continue
        for log_id in sorted(_showing_logs(ca.get("sightings"))):
            listed = listed_by_log.get(log_id)
            if listed is None or sha in listed:
                continue
            others = sum(
                1 for other, certs in listed_by_log.items() if other != log_id and sha in certs
            )
            rows.append(
                {
                    "kind": KIND,
                    "sha256": sha,
                    "spki_sha256": spki,
                    "log_id": log_id,
                    "also_listed_by": others,
                }
            )
    rows.sort(key=lambda row: (row["log_id"], row["sha256"]))
    return rows


def untrusted_sha256s(
    catalog: object, listed_by_log: Mapping[str, Set[str]]
) -> frozenset[str] | None:
    """Certificate SHA-256 values to mark, or None when no showing log has a list."""
    if not _any_list(catalog, listed_by_log):
        return None
    return frozenset(row["sha256"] for row in findings(catalog, listed_by_log))


def _any_list(catalog: object, listed_by_log: Mapping[str, Set[str]]) -> bool:
    if not isinstance(catalog, Mapping) or not listed_by_log:
        return False
    logs = catalog.get("logs")
    if isinstance(logs, list):
        for log in logs:
            if isinstance(log, Mapping):
                log_id = log.get("log_id")
                if isinstance(log_id, str) and log_id in listed_by_log:
                    return True
    cas = catalog.get("cas")
    if not isinstance(cas, list):
        return False
    for ca in cas:
        if not isinstance(ca, Mapping):
            continue
        if _showing_logs(ca.get("sightings")) & listed_by_log.keys():
            return True
    return False


def _log_hex(value: object) -> str | None:
    """32-byte log id as 64 lowercase hex. The log list writes the same id in base64."""
    if not isinstance(value, str) or value == "":
        return None
    if _HEX64.fullmatch(value) is not None:
        return value
    try:
        raw = base64.b64decode(value, validate=True)
    except binascii.Error:
        return None
    if len(raw) != 32:
        return None
    return raw.hex()


def _showing_logs(sightings: object) -> set[str]:
    if not isinstance(sightings, list):
        return set()
    found: set[str] = set()
    for item in sightings:
        if not isinstance(item, Mapping):
            continue
        log_id = item.get("log_id")
        if isinstance(log_id, str) and _HEX64.fullmatch(log_id) is not None:
            found.add(log_id)
    return found
