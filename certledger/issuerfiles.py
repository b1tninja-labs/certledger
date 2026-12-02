"""Roster of CA certificates already stored beside harvested logs.

The harvest layout is ``<entries>/<log-slug>/issuers/<64 lowercase hex>.der``.
Those files are chain certificates a log served as ``extra_data``. The log
signature does not cover them. A root in a vendor trust store is not this set.
This module does not treat the files as trusted.

``summarize`` counts ``.der`` names under each log's ``issuers`` directory. It
does not parse the DER, and it does not open a network connection. One entries
directory is one stored prefix and one path, so ``may_claim_absent`` is false
on every document.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from .queryschema import forbidden_strings

SCHEMA = "certledger.ca-roster/1"
LIMITS = ("stored prefix only", "single path")

__all__ = ["LIMITS", "SCHEMA", "summarize"]


def summarize(entries: Path | None) -> dict[str, Any]:
    """Count issuer ``.der`` files under ``entries``.

    ``entries`` is the harvest root ``<entries>/<log-slug>/issuers/``. When
    ``entries`` is None or not a directory, the counts are zero. A log with no
    ``.der`` file is omitted. The list is sorted by slug.
    """
    if entries is None or not entries.is_dir():
        return _document(0, [])
    found: list[tuple[str, int]] = []
    for slug_dir in entries.iterdir():
        if not slug_dir.is_dir():
            continue
        count = _count_der(slug_dir / "issuers")
        if count == 0:
            continue
        found.append((slug_dir.name, count))
    found.sort()
    logs = [{"slug": slug, "issuer_files": count} for slug, count in found]
    return _document(sum(count for _, count in found), logs)


def _count_der(issuers: Path) -> int:
    """``.der`` files directly in ``issuers``. Names are counted; bytes are not read."""
    if not issuers.is_dir():
        return 0
    count = 0
    for path in issuers.iterdir():
        if path.is_file() and path.suffix == ".der":
            count += 1
    return count


def _document(issuer_files: int, logs: list[dict[str, Any]]) -> dict[str, Any]:
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "limits": list(LIMITS),
        "issuer_files": issuer_files,
        "logs": logs,
    }
    if forbidden_strings(document):
        raise ValueError("a string value contains a forbidden phrase")
    return document
