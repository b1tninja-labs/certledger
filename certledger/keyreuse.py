"""Counts of one subject public key on more than one certificate.

`subject_spki` in the query index is the SHA-256 of the certificate's
SubjectPublicKeyInfo. The same certificate copied into several logs shares an
identity and is not reuse. Reuse is two identities, two different signed
certificates, on one key.

The count is keyed by the first 8 bytes of that hash. Four bytes already collide
once in the stored prefix of 84,845 keys. Eight bytes is the short key: at a few
billion distinct keys an accidental pair is rare, and a bucket that holds two
full hashes is reported as a prefix collision rather than as reuse. The full
hash stays on every reused row so the collision can be checked.

Reuse is interesting when the certificates do not carry the same DNS names.
`unshared_names` is names on at least one certificate of the key and not on
every certificate. Rows are ordered by that count.

Nothing here says a key that appears once is a good key, or that a name is
absent from the log.
"""

from __future__ import annotations

import sqlite3
from typing import Any

from .queryschema import forbidden_strings

SCHEMA = "certledger.key-reuse/1"
PREFIX_BYTES = 8
HIT_CAP = 200
NAME_CAP = 8
LIMITS = ("stored prefix only", "single path")

__all__ = ["HIT_CAP", "PREFIX_BYTES", "SCHEMA", "summarize", "validate"]

_GROUP = """
SELECT subject_spki,
       COUNT(*) AS leaves,
       COUNT(DISTINCT identity) AS identities,
       COUNT(DISTINCT log_slug) AS logs
FROM leaves
WHERE subject_spki IS NOT NULL AND length(subject_spki) = 32
GROUP BY subject_spki
"""


def summarize(connection: sqlite3.Connection) -> dict[str, Any]:
    """Reuse counts for the keys in this index. Read-only."""
    rows = connection.execute(_GROUP).fetchall()
    buckets: dict[bytes, list[Any]] = {}
    distinct = 0
    reused_keys = 0
    reused_identities = 0
    log_copies = 0
    reused: list[dict[str, Any]] = []
    for row in rows:
        raw = row["subject_spki"]
        if not isinstance(raw, bytes) or len(raw) != 32:
            continue
        distinct += 1
        identities = int(row["identities"])
        leaves = int(row["leaves"])
        logs = int(row["logs"])
        prefix = raw[:PREFIX_BYTES]
        buckets.setdefault(prefix, []).append(raw)
        if identities > 1:
            reused_keys += 1
            reused_identities += identities
            reused.append(
                {
                    "prefix": prefix.hex(),
                    "subject_spki_sha256": raw.hex(),
                    "identities": identities,
                    "leaves": leaves,
                    "logs": logs,
                }
            )
        elif leaves > 1:
            log_copies += 1
    _attach_names(connection, reused)
    reused.sort(
        key=lambda item: (
            -int(item["unshared_names"]),
            -int(item["identities"]),
            str(item["prefix"]),
        )
    )
    truncated = len(reused) > HIT_CAP
    collisions = [
        {"prefix": prefix.hex(), "keys": len(full)}
        for prefix, full in sorted(buckets.items())
        if len(full) > 1
    ]
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "prefix_bytes": PREFIX_BYTES,
        "distinct_keys": distinct,
        "reused_keys": reused_keys,
        "reused_identities": reused_identities,
        "different_names": sum(1 for item in reused if item["unshared_names"] > 0),
        "same_certificate_in_several_logs": log_copies,
        "prefix_collisions": len(collisions),
        "keys": reused[:HIT_CAP],
        "collisions": collisions[:HIT_CAP],
        "truncated": truncated,
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }
    problems = forbidden_strings(document)
    if problems:
        raise ValueError("a string value contains a forbidden phrase")
    return document


def _attach_names(connection: sqlite3.Connection, reused: list[dict[str, Any]]) -> None:
    """DNS names that are not on every certificate of a reused key.

    One leaf per identity stands for that certificate. A name on that leaf and
    not on every identity's leaf is unshared.
    """
    for item in reused:
        item["unshared_names"] = 0
        item["shared_names"] = 0
        item["names"] = []
    wanted = {str(item["subject_spki_sha256"]) for item in reused}
    if not wanted:
        return
    first: dict[tuple[bytes, bytes], tuple[str, int]] = {}
    for row in connection.execute(
        "SELECT subject_spki, identity, log_slug, leaf_index FROM leaves "
        "WHERE subject_spki IS NOT NULL AND length(subject_spki) = 32 "
        "ORDER BY log_slug, leaf_index"
    ):
        raw = row["subject_spki"]
        identity = row["identity"]
        if not isinstance(raw, bytes) or raw.hex() not in wanted or not isinstance(identity, bytes):
            continue
        key = (raw, identity)
        if key not in first:
            first[key] = (str(row["log_slug"]), int(row["leaf_index"]))
    slots = set(first.values())
    names: dict[tuple[str, int], set[str]] = {}
    for row in connection.execute("SELECT log_slug, leaf_index, name FROM names"):
        slot = (str(row["log_slug"]), int(row["leaf_index"]))
        if slot not in slots or not isinstance(row["name"], str):
            continue
        names.setdefault(slot, set()).add(row["name"])
    by_spki: dict[bytes, list[set[str]]] = {}
    for (raw, _identity), slot in first.items():
        by_spki.setdefault(raw, []).append(names.get(slot, set()))
    gaps: dict[str, tuple[int, int, list[str]]] = {}
    for raw, sets in by_spki.items():
        if len(sets) < 2:
            continue
        shared = set.intersection(*sets)
        only: set[str] = set()
        for group in sets:
            only |= group - shared
        gaps[raw.hex()] = (len(only), len(shared), sorted(only)[:NAME_CAP])
    for item in reused:
        unshared, shared_count, sample = gaps.get(str(item["subject_spki_sha256"]), (0, 0, []))
        item["unshared_names"] = unshared
        item["shared_names"] = shared_count
        item["names"] = sample


def validate(document: dict[str, Any]) -> list[str]:
    """Problems in a key-reuse document. An empty list is a document this module can return."""
    problems: list[str] = []
    if document.get("schema") != SCHEMA:
        problems.append("schema is certledger.key-reuse/1")
    if document.get("prefix_bytes") != PREFIX_BYTES:
        problems.append("prefix_bytes is 8")
    if document.get("may_claim_absent") is not False:
        problems.append("the flag stays false")
    if list(document.get("limits") or ()) != list(LIMITS):
        problems.append("limits are the two stored-prefix lines")
    keys = document.get("keys")
    if not isinstance(keys, list):
        problems.append("keys is a list")
    elif len(keys) > HIT_CAP:
        problems.append("keys holds at most 200 rows")
    if forbidden_strings(document):
        problems.append("a string value contains a forbidden phrase")
    return problems
