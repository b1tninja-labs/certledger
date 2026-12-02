"""Poor-issuance counts over one stored prefix.

Three rules, read off the query index. A short serial is a positive serial
integer whose bit length is under 64. The count is distinct (issuer, identity)
pairs, and one identity logged twice is one pair. Groups roll those pairs up by
issuer and bit length.

A repeated serial is one issuer and one serial integer on more than one
identity. The count is how many such issuer-and-serial pairs there are. A
subject public key at two issuers is one 32-byte subject_spki with more than
one issuer and more than one identity. The count is those keys.

A renewal shares a key and an issuer. A certificate copied into several logs
shares an identity. Neither is a rule here. may_claim_absent stays false: one
stored prefix is one path.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field
from typing import Any

from .queryschema import forbidden_strings

SCHEMA = "certledger.wall/1"
SHORT_BITS = 64
GROUP_CAP = 20
HIT_CAP = 20
LEAF_CAP = 8
LIMITS = ("stored prefix only", "single path")

_SHORT = "short-serial"
_REPEATED = "repeated-serial"
_KEY = "key-many-issuers"
_RULE_IDS = (_SHORT, _REPEATED, _KEY)
_TITLES = {
    _SHORT: "Serial shorter than 64 bits",
    _REPEATED: "One serial on two certificates from one issuer",
    _KEY: "One subject public key at two issuers",
}
_HEX = frozenset("0123456789abcdef")
_LEAVES = """
SELECT log_slug, leaf_index, identity, issuer, subject_spki, serial
FROM leaves
"""

__all__ = [
    "GROUP_CAP",
    "HIT_CAP",
    "LEAF_CAP",
    "SCHEMA",
    "SHORT_BITS",
    "summarize",
    "validate",
]


@dataclass(frozen=True, slots=True)
class _ShortRow:
    bit_length: int
    issuer: str
    leaf_index: int
    log_slug: str
    serial: str


@dataclass
class _SerialUse:
    identities: set[bytes] = field(default_factory=set)
    leaves: list[tuple[str, int]] = field(default_factory=list)


@dataclass
class _KeyUse:
    issuers: set[bytes] = field(default_factory=set)
    identities: set[bytes] = field(default_factory=set)
    leaves: int = 0


def summarize(connection: sqlite3.Connection) -> dict[str, Any]:
    """Poor-issuance rules for the leaves in this index. Read-only."""
    short, serials, keys = _collect(connection)
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "may_claim_absent": False,
        "limits": list(LIMITS),
        "rules": [
            _short_rule(short),
            _repeated_rule(serials),
            _key_rule(keys),
        ],
    }
    if forbidden_strings(document):
        raise ValueError("a string value contains a forbidden phrase")
    return document


def validate(document: dict[str, Any]) -> list[str]:
    """Problems in a poor-issuance document. An empty list is a document this module can return."""
    problems: list[str] = []
    if document.get("schema") != SCHEMA:
        problems.append("schema is certledger.wall/1")
    if document.get("may_claim_absent") is not False:
        problems.append("the flag stays false")
    if list(document.get("limits") or ()) != list(LIMITS):
        problems.append("limits are the two stored-prefix lines")
    problems.extend(_rule_problems(document.get("rules")))
    if forbidden_strings(document):
        problems.append("a string value contains a forbidden phrase")
    return problems


def _collect(
    connection: sqlite3.Connection,
) -> tuple[
    dict[tuple[str, bytes], _ShortRow],
    dict[tuple[str, str], _SerialUse],
    dict[bytes, _KeyUse],
]:
    short: dict[tuple[str, bytes], _ShortRow] = {}
    serials: dict[tuple[str, str], _SerialUse] = {}
    keys: dict[bytes, _KeyUse] = {}
    for row in connection.execute(_LEAVES):
        identity = _as_bytes(row["identity"])
        slug = row["log_slug"]
        index = row["leaf_index"]
        if (
            identity is None
            or not isinstance(slug, str)
            or isinstance(index, bool)
            or not isinstance(index, int)
        ):
            continue
        issuer = _as_bytes(row["issuer"])
        issuer_hex = "" if issuer is None else issuer.hex()
        serial = _serial(row["serial"])
        spki = _as_bytes(row["subject_spki"])
        if serial is not None:
            _take_serial(short, serials, identity, issuer, issuer_hex, serial, slug, index)
        if spki is not None and len(spki) == 32:
            _take_key(keys, spki, identity, issuer)
    return short, serials, keys


def _take_serial(
    short: dict[tuple[str, bytes], _ShortRow],
    serials: dict[tuple[str, str], _SerialUse],
    identity: bytes,
    issuer: bytes | None,
    issuer_hex: str,
    serial: str,
    slug: str,
    index: int,
) -> None:
    value = int(serial, 16)
    bits = value.bit_length()
    if value > 0 and bits < SHORT_BITS:
        key = (issuer_hex, identity)
        candidate = _ShortRow(bits, issuer_hex, index, slug, serial)
        current = short.get(key)
        if current is None or _before(candidate, current):
            short[key] = candidate
    if issuer is None:
        return
    group = serials.get((issuer_hex, serial))
    if group is None:
        group = _SerialUse()
        serials[(issuer_hex, serial)] = group
    group.identities.add(identity)
    group.leaves.append((slug, index))


def _before(candidate: _ShortRow, current: _ShortRow) -> bool:
    """Earliest leaf of the shortest serial wins the one hit for that pair."""
    return (candidate.bit_length, candidate.log_slug, candidate.leaf_index) < (
        current.bit_length,
        current.log_slug,
        current.leaf_index,
    )


def _take_key(
    keys: dict[bytes, _KeyUse], spki: bytes, identity: bytes, issuer: bytes | None
) -> None:
    group = keys.get(spki)
    if group is None:
        group = _KeyUse()
        keys[spki] = group
    if issuer is not None:
        group.issuers.add(issuer)
    group.identities.add(identity)
    group.leaves += 1


def _short_rule(short: dict[tuple[str, bytes], _ShortRow]) -> dict[str, Any]:
    grouped: dict[tuple[str, int], int] = {}
    for hit in short.values():
        bucket = (hit.issuer, hit.bit_length)
        grouped[bucket] = grouped.get(bucket, 0) + 1
    ordered = sorted(grouped.items(), key=lambda item: (-item[1], item[0][0], item[0][1]))
    hits = sorted(short.values(), key=lambda hit: (hit.bit_length, hit.log_slug, hit.leaf_index))
    return {
        "id": _SHORT,
        "title": _TITLES[_SHORT],
        "count": len(short),
        "groups": [
            {"issuer": issuer, "bit_length": bits, "certificates": certificates}
            for (issuer, bits), certificates in ordered[:GROUP_CAP]
        ],
        "hits": [
            {
                "log_slug": hit.log_slug,
                "leaf_index": hit.leaf_index,
                "serial": hit.serial,
                "bit_length": hit.bit_length,
                "issuer": hit.issuer,
            }
            for hit in hits[:HIT_CAP]
        ],
        "truncated": len(ordered) > GROUP_CAP,
    }


def _repeated_rule(serials: dict[tuple[str, str], _SerialUse]) -> dict[str, Any]:
    qualifying = [
        (issuer, serial, group)
        for (issuer, serial), group in serials.items()
        if len(group.identities) > 1
    ]
    qualifying.sort(key=lambda item: (-len(item[2].identities), item[0], item[1]))
    hits: list[dict[str, Any]] = []
    for issuer, serial, group in qualifying[:HIT_CAP]:
        leaves = sorted(group.leaves)[:LEAF_CAP]
        hits.append(
            {
                "issuer": issuer,
                "serial": serial,
                "identities": len(group.identities),
                "leaves": [{"log_slug": slug, "leaf_index": index} for slug, index in leaves],
            }
        )
    return {
        "id": _REPEATED,
        "title": _TITLES[_REPEATED],
        "count": len(qualifying),
        "hits": hits,
        "truncated": len(qualifying) > HIT_CAP,
    }


def _key_rule(keys: dict[bytes, _KeyUse]) -> dict[str, Any]:
    qualifying = [
        (spki, group)
        for spki, group in keys.items()
        if len(group.issuers) > 1 and len(group.identities) > 1
    ]
    qualifying.sort(key=lambda item: (-len(item[1].issuers), -len(item[1].identities), item[0]))
    return {
        "id": _KEY,
        "title": _TITLES[_KEY],
        "count": len(qualifying),
        "hits": [
            {
                "subject_spki_sha256": spki.hex(),
                "issuers": len(group.issuers),
                "identities": len(group.identities),
                "leaves": group.leaves,
            }
            for spki, group in qualifying[:HIT_CAP]
        ],
        "truncated": len(qualifying) > HIT_CAP,
    }


def _rule_problems(rules: object) -> list[str]:
    if not isinstance(rules, list) or len(rules) != len(_RULE_IDS):
        return ["rules holds short-serial, repeated-serial and key-many-issuers"]
    problems: list[str] = []
    for rule, rule_id in zip(rules, _RULE_IDS, strict=True):
        if (
            not isinstance(rule, dict)
            or rule.get("id") != rule_id
            or rule.get("title") != _TITLES[rule_id]
        ):
            return ["rules holds short-serial, repeated-serial and key-many-issuers"]
        problems.extend(_one_rule(rule_id, rule))
    return problems


def _one_rule(rule_id: str, rule: dict[str, Any]) -> list[str]:
    problems: list[str] = []
    count = rule.get("count")
    if isinstance(count, bool) or not isinstance(count, int):
        problems.append("count is an integer")
    hits = rule.get("hits")
    if not isinstance(hits, list) or len(hits) > HIT_CAP:
        problems.append("hits holds at most 20 rows")
    if not isinstance(rule.get("truncated"), bool):
        problems.append("truncated is a boolean")
    if rule_id == _SHORT:
        groups = rule.get("groups")
        if not isinstance(groups, list) or len(groups) > GROUP_CAP:
            problems.append("groups holds at most 20 rows")
    if rule_id == _REPEATED and isinstance(hits, list):
        for hit in hits:
            leaves = hit.get("leaves") if isinstance(hit, dict) else None
            if not isinstance(leaves, list) or len(leaves) > LEAF_CAP:
                problems.append("repeated-serial leaves hold at most 8 rows")
                break
    return problems


def _serial(value: object) -> str | None:
    """Canonical lowercase hex for a stored serial, or None when it is not hex."""
    if not isinstance(value, str) or value == "":
        return None
    folded = value.lower()
    if any(character not in _HEX for character in folded):
        return None
    return format(int(folded, 16), "x")


def _as_bytes(value: object) -> bytes | None:
    if isinstance(value, bytes):
        return value
    if isinstance(value, bytearray | memoryview):
        return bytes(value)
    return None
