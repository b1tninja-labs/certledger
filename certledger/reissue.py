"""Same issuer, same DNS name, two certificates. A hint to ask about the earlier one.

A precertificate and the final certificate are not this list: only `x509`
entries are grouped. A name with more than two certificates under one issuer
is counted and not paired. Twenty thousand certificates for one name are not
"the previous certificate".

Leaf order is meaningful inside one log, where a lower leaf index was accepted
earlier. Two logs do not share a clock here, so those pairs are listed without
calling either one earlier and report no gap. A same-log pair reports the gap between the
two leaves' log timestamps and between their certificates' notBefore values, each later
minus earlier in milliseconds, or None when either side was not stored. Nothing in this
module fetches a CRL.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .queryschema import forbidden_strings

SCHEMA = "certledger.reissue/2"
LIMITS = ("stored prefix only", "single path")
HIT_CAP = 30

__all__ = ["HIT_CAP", "SCHEMA", "summarize"]

_PAIRS = """
SELECT l.issuer AS issuer, n.name AS name
FROM leaves AS l
JOIN names AS n ON n.log_slug = l.log_slug AND n.leaf_index = l.leaf_index
WHERE l.entry_type = 'x509' AND l.issuer IS NOT NULL
GROUP BY l.issuer, n.name
HAVING COUNT(DISTINCT l.identity) = 2
ORDER BY n.name
LIMIT ?
"""

_CROWDED = """
SELECT COUNT(*) FROM (
    SELECT l.issuer, n.name
    FROM leaves AS l
    JOIN names AS n ON n.log_slug = l.log_slug AND n.leaf_index = l.leaf_index
    WHERE l.entry_type = 'x509' AND l.issuer IS NOT NULL
    GROUP BY l.issuer, n.name
    HAVING COUNT(DISTINCT l.identity) > 2
)
"""

_LEAVES = """
SELECT l.identity AS identity, l.serial AS serial, l.log_slug AS log_slug,
       MIN(l.leaf_index) AS leaf_index, l.timestamp_ms AS timestamp_ms,
       l.not_before_ms AS not_before_ms
FROM leaves AS l
JOIN names AS n ON n.log_slug = l.log_slug AND n.leaf_index = l.leaf_index
WHERE l.entry_type = 'x509' AND l.issuer = ? AND n.name = ?
GROUP BY l.identity, l.log_slug
ORDER BY l.log_slug, leaf_index
"""


def summarize(connection: sqlite3.Connection) -> dict[str, Any]:
    """Pairs to ask about, and how many names have more than a pair."""
    rows = connection.execute(_PAIRS, (HIT_CAP + 1,)).fetchall()
    truncated = len(rows) > HIT_CAP
    pairs = [_pair(connection, row["issuer"], row["name"]) for row in rows[:HIT_CAP]]
    crowded = int(connection.execute(_CROWDED).fetchone()[0])
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "pairs": pairs,
        "pair_count_shown": len(pairs),
        "crowded_names": crowded,
        "truncated": truncated,
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }
    if forbidden_strings(document):
        raise ValueError("a string value contains a forbidden phrase")
    return document


def _pair(connection: sqlite3.Connection, issuer: bytes, name: str) -> dict[str, Any]:
    found = connection.execute(_LEAVES, (issuer, name)).fetchall()
    by_identity: dict[bytes, list[Any]] = {}
    for row in found:
        by_identity.setdefault(row["identity"], []).append(row)
    identities = list(by_identity)
    leaves = [
        {
            "log_slug": str(row["log_slug"]),
            "leaf_index": int(row["leaf_index"]),
            "serial": row["serial"] if isinstance(row["serial"], str) else "",
        }
        for rows in by_identity.values()
        for row in rows
    ]
    earlier = later = None
    order = "different-logs"
    if len(identities) == 2:
        left, right = identities
        shared = {row["log_slug"] for row in by_identity[left]} & {
            row["log_slug"] for row in by_identity[right]
        }
        if shared:
            log = sorted(shared)[0]
            left_index = min(
                int(row["leaf_index"]) for row in by_identity[left] if row["log_slug"] == log
            )
            right_index = min(
                int(row["leaf_index"]) for row in by_identity[right] if row["log_slug"] == log
            )
            first, second = (left, right) if left_index <= right_index else (right, left)
            earlier = _one(by_identity[first], log)
            later = _one(by_identity[second], log)
            order = "same-log"
    return {
        "name": name,
        "issuer": issuer.hex(),
        "order": order,
        "earlier": earlier,
        "later": later,
        "gap": _gap(earlier, later),
        "leaves": leaves,
    }


def _one(rows: list[Any], log: str) -> dict[str, Any]:
    row = min(
        (item for item in rows if item["log_slug"] == log), key=lambda item: int(item["leaf_index"])
    )
    serial = row["serial"] if isinstance(row["serial"], str) else ""
    return {
        "log_slug": log,
        "leaf_index": int(row["leaf_index"]),
        "serial": serial,
        "timestamp_ms": _millis(row["timestamp_ms"]),
        "not_before_ms": _millis(row["not_before_ms"]),
    }


def _millis(value: object) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _gap(earlier: dict[str, Any] | None, later: dict[str, Any] | None) -> dict[str, Any] | None:
    """Later minus earlier, per clock; None for a pair that is not ordered."""
    if earlier is None or later is None:
        return None
    gap: dict[str, Any] = {}
    for key in ("timestamp_ms", "not_before_ms"):
        a, b = earlier[key], later[key]
        gap[key] = b - a if a is not None and b is not None else None
    return gap
