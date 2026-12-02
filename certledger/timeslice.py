"""A wall-clock window read across logs, closed by each log's own merge delay.

A slice is `[start_ms, end_ms)`. A log closes when one of its signed heads is dated
at or after `end_ms` plus that log's Maximum Merge Delay. RFC 9162 section 8.3
paragraph 7: an SCT is checked against a signed tree head dated after the SCT
timestamp plus the MMD. The MMD is the one the log declared. A log with no MMD
stays unknown. A head still inside the delay leaves the log pending: the log was
not yet obliged to have merged a certificate accepted at `end_ms`.

The read is the index range from the cursor (the last closed tree size) up to the
closing head. The cohort is the leaves in that range whose own timestamp falls in
the window. A leaf dated earlier arrived with this head and is counted as late. A
leaf dated at or after `end_ms` belongs to a later window.

`may_claim_absent` is false. A count of how many closed logs include an identity
is how many of those trees held it. Nothing here fetches, and nothing here deletes
stored bytes.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping, Sequence
from typing import Any, cast

from .queryschema import forbidden_strings

SCHEMA = "certledger.time-slice/1"
LIMITS = (
    "stored prefix only",
    "single path",
    "a log closes on its own merge delay",
)

__all__ = ["LIMITS", "SCHEMA", "cohort", "plan"]

_HEX = frozenset("0123456789abcdef")


def plan(start_ms: int, end_ms: int, logs: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Which logs can close `[start_ms, end_ms)`, and the index range each one should read.

    `logs` entries carry `slug`, `mmd_ms` (or null), `cursor` (last closed tree size,
    default 0), and `heads`. A head is `tree_size`, `timestamp`, and `root_hash`
    (64 lowercase hex). The closing head is the earliest one dated at or after
    `end_ms + mmd_ms` whose tree is at least the cursor. A newest head smaller than
    the cursor is refused: a tree head does not shrink.
    """
    start, end = _window(start_ms, end_ms)
    rows = [_log(item, end) for item in logs]
    rows.sort(key=lambda item: str(item["slug"]).casefold())
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "start_ms": start,
        "end_ms": end,
        "logs": rows,
        "closed": sum(1 for item in rows if item["status"] == "closed"),
        "pending": sum(1 for item in rows if item["status"] == "pending"),
        "unknown": sum(1 for item in rows if item["status"] == "unknown"),
        "refused": sum(1 for item in rows if item["status"] == "refused"),
        "limits": list(LIMITS),
    }
    _refuse_phrases(document)
    return document


def cohort(connection: sqlite3.Connection, decided: Mapping[str, Any]) -> dict[str, Any]:
    """How many indexed identities in the window each closed log includes.

    Leaves in a closed read range dated before the window are `late`. Leaves dated
    at or after `end_ms` are `ahead`. A null timestamp is `untimed`. Counts are of
    stored rows. An identity in fewer logs than `closed` was not in those other
    stored ranges; that is not a claim about a log that was not read.
    """
    if decided.get("schema") != SCHEMA:
        raise ValueError("cohort expects a certledger.time-slice/1 plan")
    start, end = _window(decided.get("start_ms"), decided.get("end_ms"))
    logs = decided.get("logs")
    if not isinstance(logs, list):
        raise ValueError("plan logs must be a list")
    by_identity: dict[bytes, set[str]] = {}
    late = 0
    ahead = 0
    untimed = 0
    closed = 0
    for item in logs:
        if not isinstance(item, Mapping) or item.get("status") != "closed":
            continue
        slug = item.get("slug")
        read_from = item.get("read_from")
        read_to = item.get("read_to")
        if not isinstance(slug, str) or not _whole(read_from) or not _whole(read_to):
            continue
        closed += 1
        found = connection.execute(
            "SELECT identity, timestamp_ms FROM leaves "
            "WHERE log_slug = ? AND leaf_index >= ? AND leaf_index < ?",
            (slug, read_from, read_to),
        )
        for row in found:
            stamp = row["timestamp_ms"]
            if stamp is None:
                untimed += 1
                continue
            if not _whole(stamp):
                untimed += 1
                continue
            if stamp < start:
                late += 1
                continue
            if stamp >= end:
                ahead += 1
                continue
            identity = row["identity"]
            if isinstance(identity, bytes) and len(identity) == 32:
                by_identity.setdefault(identity, set()).add(slug)
    histogram: dict[int, int] = {}
    for slugs in by_identity.values():
        histogram[len(slugs)] = histogram.get(len(slugs), 0) + 1
    seen = [{"logs": width, "identities": count} for width, count in sorted(histogram.items())]
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "start_ms": start,
        "end_ms": end,
        "closed_logs": closed,
        "identities": len(by_identity),
        "seen_in": seen,
        "late": late,
        "ahead": ahead,
        "untimed": untimed,
        "limits": list(LIMITS),
    }
    _refuse_phrases(document)
    return document


def _log(item: Mapping[str, Any], end_ms: int) -> dict[str, Any]:
    slug = item.get("slug")
    if not isinstance(slug, str) or slug == "":
        raise ValueError("a log needs a slug")
    mmd = item.get("mmd_ms", None)
    if mmd is not None and not _whole(mmd):
        raise ValueError(f"{slug}: mmd_ms must be null or a non-negative integer")
    cursor = item.get("cursor", 0)
    if not _whole(cursor):
        raise ValueError(f"{slug}: cursor must be a non-negative integer")
    heads = _heads(slug, item.get("heads"))
    record: dict[str, Any] = {
        "slug": slug,
        "status": "pending",
        "mmd_ms": mmd,
        "cursor": cursor,
        "due_ms": None if mmd is None else end_ms + mmd,
        "head": None,
        "read_from": None,
        "read_to": None,
    }
    if not heads:
        record["status"] = "unknown" if mmd is None else "pending"
        return record
    newest = max(heads, key=lambda head: (head["tree_size"], head["timestamp"]))
    if newest["tree_size"] < cursor:
        record["status"] = "refused"
        record["head"] = newest
        return record
    if mmd is None:
        record["status"] = "unknown"
        return record
    due = end_ms + mmd
    ready = [head for head in heads if head["timestamp"] >= due and head["tree_size"] >= cursor]
    if not ready:
        record["head"] = newest
        return record
    closing = min(ready, key=lambda head: (head["timestamp"], head["tree_size"]))
    record["status"] = "closed"
    record["head"] = closing
    record["read_from"] = cursor
    record["read_to"] = closing["tree_size"]
    return record


def _heads(slug: str, value: object) -> list[dict[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, Sequence) or isinstance(value, bytes | str):
        raise ValueError(f"{slug}: heads must be a list")
    parsed: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, Mapping):
            raise ValueError(f"{slug}: a head must be an object")
        size = item.get("tree_size")
        stamp = item.get("timestamp")
        digest = item.get("root_hash")
        if not _whole(size) or not _whole(stamp):
            raise ValueError(f"{slug}: a head needs a tree_size and a timestamp")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(char not in _HEX for char in digest)
        ):
            raise ValueError(f"{slug}: root_hash must be 64 lowercase hex characters")
        parsed.append({"tree_size": size, "timestamp": stamp, "root_hash": digest})
    return parsed


def _window(start: object, end: object) -> tuple[int, int]:
    if not _whole(start) or not _whole(end) or cast(int, start) >= cast(int, end):
        raise ValueError("a slice needs start_ms and end_ms, with start_ms < end_ms")
    return cast(int, start), cast(int, end)


def _whole(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _refuse_phrases(document: Mapping[str, Any]) -> None:
    if forbidden_strings(document):
        raise ValueError("a string value contains a forbidden phrase")
