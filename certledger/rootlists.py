"""How captured get-roots lists overlap.

A log may publish the roots it accepts (`get-roots`). That list is unsigned, and
it is one log's claim. One log is not enough. Two logs run by one operator are
still one operator: the operator name is a separate entry in the log list's
operators section, which is how Chrome distinguishes log operators.

`list_agreement` counts logs. `matrix` counts operators. Neither is a trust
decision. A certificate named by two operators is two unsigned claims.
`docs/root-fanout-1.md` records the page sections and the 2026-11-17 capture.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json
import re
from collections.abc import Mapping, Sequence, Set
from pathlib import Path
from typing import Any

from asn1core import Asn1Error, parse_certificate

__all__ = [
    "INDEPENDENT_LOGS",
    "INDEPENDENT_OPERATORS",
    "across_logs",
    "chain_end_counts",
    "different_subjects",
    "list_agreement",
    "load_root_view",
    "logs_from_captures",
    "matrix",
]

INDEPENDENT_LOGS = 2
INDEPENDENT_OPERATORS = 2
_HEX64 = re.compile(r"[0-9a-f]{64}")


def list_agreement(listed_by_log: Mapping[str, Set[str]]) -> dict[str, int]:
    """How the captured get-roots lists overlap.

    `corroborated` is certificates that appear on at least `INDEPENDENT_LOGS`
    lists. `one_log` is certificates that appear on exactly one.
    """
    counts = _counts(listed_by_log)
    return {
        "logs": len(listed_by_log),
        "certificates": len(counts),
        "corroborated": sum(1 for count in counts.values() if count >= INDEPENDENT_LOGS),
        "one_log": sum(1 for count in counts.values() if count == 1),
        "independent_logs": INDEPENDENT_LOGS,
    }


def chain_end_counts(
    catalog: object, listed_by_log: Mapping[str, Set[str]]
) -> dict[str, int] | None:
    """Certificate SHA-256 to list-count, for certificates a stored chain ended on.

    None when none of the catalog's logs has a captured list. A chain that
    ended on a certificate no captured list includes is counted as zero.
    A subordinate, which has an issuer edge, is omitted.
    """
    if not isinstance(catalog, Mapping) or not _covers(catalog, listed_by_log):
        return None
    counts = _counts(listed_by_log)
    ended: dict[str, int] = {}
    cas = catalog.get("cas")
    if not isinstance(cas, list):
        return ended
    for ca in cas:
        if not isinstance(ca, Mapping):
            continue
        issuers = ca.get("issuers")
        if not isinstance(issuers, list) or issuers:
            continue
        sha = ca.get("sha256")
        if not isinstance(sha, str) or _HEX64.fullmatch(sha) is None:
            continue
        ended[sha] = counts.get(sha, 0)
    return ended


def _counts(listed_by_log: Mapping[str, Set[str]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for certs in listed_by_log.values():
        for sha in certs:
            if isinstance(sha, str) and _HEX64.fullmatch(sha) is not None:
                counts[sha] = counts.get(sha, 0) + 1
    return counts


def _covers(catalog: Mapping[str, Any], listed_by_log: Mapping[str, Set[str]]) -> bool:
    if not listed_by_log:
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
        sightings = ca.get("sightings")
        if not isinstance(sightings, list):
            continue
        for item in sightings:
            if not isinstance(item, Mapping):
                continue
            log_id = item.get("log_id")
            if isinstance(log_id, str) and log_id in listed_by_log:
                return True
    return False


def logs_from_captures(captures: object) -> list[dict[str, Any]]:
    """One row per log that returned get-roots with a certificate array.

    Two captures for one log are united. The operator is the log-list operator
    name stored on the capture. A blank name stays `(unnamed)`.
    """
    if not isinstance(captures, list):
        return []
    found: dict[str, dict[str, Any]] = {}
    for row in captures:
        if not isinstance(row, Mapping):
            continue
        if row.get("endpoint") != "get-roots" or row.get("http_status") != 200:
            continue
        if row.get("error"):
            continue
        log_id = _log_hex(row.get("log_id"))
        hashes = row.get("certificate_sha256")
        if log_id is None or not isinstance(hashes, list):
            continue
        bucket = found.get(log_id)
        if bucket is None:
            bucket = {
                "log_id": log_id,
                "operator": _label(row.get("operator")),
                "slug": _text(row.get("slug")),
                "description": _text(row.get("description")),
                "state": _text(row.get("state")),
                "url": _text(row.get("url")),
                "certificates": set(),
            }
            found[log_id] = bucket
        elif bucket["operator"] == "(unnamed)":
            named = _text(row.get("operator"))
            if named:
                bucket["operator"] = named
        certs = bucket["certificates"]
        assert isinstance(certs, set)
        for item in hashes:
            if isinstance(item, str) and _HEX64.fullmatch(item) is not None:
                certs.add(item)
    logs: list[dict[str, Any]] = []
    for bucket in found.values():
        certs = bucket["certificates"]
        assert isinstance(certs, set)
        bucket["certificates"] = frozenset(certs)
        logs.append(bucket)
    logs.sort(
        key=lambda item: (str(item["operator"]).casefold(), str(item["slug"]), str(item["log_id"]))
    )
    return logs


def matrix(
    logs: Sequence[Mapping[str, Any]], subjects: Mapping[str, str] | None = None
) -> dict[str, Any]:
    """Certificates against operators, and the log indexes that include each one.

    `listed` indexes `logs` in this document. `by_operator` counts only operators
    whose captured lists include the certificate. `two_operators` is certificates
    named by at least `INDEPENDENT_OPERATORS` operators. Two logs of one operator
    count once.
    """
    names = subjects or {}
    columns: list[dict[str, Any]] = []
    for index, log in enumerate(logs):
        columns.append(
            {
                "i": index,
                "operator": _label(log.get("operator")),
                "slug": _text(log.get("slug")),
                "description": _text(log.get("description")),
                "state": _text(log.get("state")),
                "log_id": _text(log.get("log_id")),
            }
        )
    operators = sorted({str(col["operator"]) for col in columns}, key=str.casefold)
    per_operator = {
        name: sum(1 for col in columns if col["operator"] == name) for name in operators
    }
    op_of = [str(col["operator"]) for col in columns]
    by_sha: dict[str, list[int]] = {}
    for index, log in enumerate(logs):
        certs = log.get("certificates")
        if isinstance(certs, str) or not isinstance(certs, Sequence | Set):
            continue
        for sha in certs:
            if isinstance(sha, str) and _HEX64.fullmatch(sha) is not None:
                by_sha.setdefault(sha, []).append(index)
    rows: list[dict[str, Any]] = []
    two_operators = 0
    one_operator = 0
    for sha, indexes in by_sha.items():
        indexes.sort()
        by_operator: dict[str, int] = {}
        for index in indexes:
            name = op_of[index]
            by_operator[name] = by_operator.get(name, 0) + 1
        op_count = len(by_operator)
        if op_count >= INDEPENDENT_OPERATORS:
            two_operators += 1
        elif op_count == 1:
            one_operator += 1
        subject = names.get(sha, "")
        rows.append(
            {
                "sha256": sha,
                "subject": subject if isinstance(subject, str) else "",
                "operators": op_count,
                "logs": len(indexes),
                "by_operator": by_operator,
                "listed": indexes,
            }
        )
    rows.sort(
        key=lambda row: (
            int(row["operators"]),
            int(row["logs"]),
            str(row["subject"]).casefold(),
            str(row["sha256"]),
        )
    )
    return {
        "operators": [{"name": name, "logs": per_operator[name]} for name in operators],
        "logs": columns,
        "rows": rows,
        "fanout": _fanout(operators, per_operator, rows, columns),
        "summary": {
            "logs": len(columns),
            "operators": len(operators),
            "certificates": len(rows),
            "two_operators": two_operators,
            "one_operator": one_operator,
            "independent_operators": INDEPENDENT_OPERATORS,
        },
    }


def _fanout(
    operators: Sequence[str],
    per_operator: Mapping[str, int],
    rows: Sequence[Mapping[str, Any]],
    columns: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Within-operator agreement and pairwise overlap of captured lists.

    A certificate is on every list when each of that operator's captured lists
    includes it. On some lists means more than one list and not every list.
    On one list means the operator has more than one captured list and exactly
    one of them includes it. `depths` counts certificates by how many of that
    operator's lists include them. `logs` is one row per captured list.
    A pair's `shared` count is certificates both operators include on at least
    one list. `smaller` is the smaller of the two operators' certificate counts.
    `only_left` is certificates the right operator's lists do not include.
    `containments` names an operator whose captured certificates are included
    in another operator's lists. `direct` is the next operator, so a list that
    is included only because it was already included in an intermediate list
    is not repeated.     `gaps` names a difference of at most six certificates:
    certificates added to a copied list, a list that would be included except
    for those certificates, or two lists that differ by a handful each way.
    `near` names one side of seven to thirteen certificates beside a longer
    list. `solo` names an operator's certificates when no other operator
    includes them, and the log pattern when that set is longer than twelve.
    `within` names a difference of at most thirteen certificates between two
    lists of one operator. `cohorts` names certificates included by exactly
    two or three operators when that set has at most twelve, and the
    organizations named most often when the set is longer.
    """
    unions: dict[str, set[str]] = {name: set() for name in operators}
    on_every: dict[str, int] = dict.fromkeys(operators, 0)
    on_some: dict[str, int] = dict.fromkeys(operators, 0)
    on_one: dict[str, int] = dict.fromkeys(operators, 0)
    only_here: dict[str, int] = dict.fromkeys(operators, 0)
    solo: dict[str, set[str]] = {name: set() for name in operators}
    depths: dict[str, dict[int, int]] = {name: {} for name in operators}
    for row in rows:
        sha = row.get("sha256")
        by_operator = row.get("by_operator")
        if not isinstance(sha, str) or not isinstance(by_operator, Mapping):
            continue
        for name, count in by_operator.items():
            if not isinstance(name, str) or name not in unions:
                continue
            if isinstance(count, bool) or not isinstance(count, int) or count < 1:
                continue
            unions[name].add(sha)
            lists = per_operator.get(name, 0)
            bucket = depths[name]
            bucket[count] = bucket.get(count, 0) + 1
            if count == lists:
                on_every[name] += 1
            elif count == 1 and lists > 1:
                on_one[name] += 1
            elif lists > 1 and count > 1:
                on_some[name] += 1
        operator_count = row.get("operators")
        if (
            isinstance(operator_count, int)
            and not isinstance(operator_count, bool)
            and operator_count == 1
        ):
            named = [name for name in by_operator if name in only_here]
            if len(named) == 1:
                only_here[named[0]] += 1
                if isinstance(sha, str):
                    solo[named[0]].add(sha)
    pairs: list[dict[str, Any]] = []
    ordered = list(operators)
    for index, left in enumerate(ordered):
        for right in ordered[index + 1 :]:
            both = unions[left] & unions[right]
            left_only = unions[left] - unions[right]
            right_only = unions[right] - unions[left]
            left_n = len(unions[left])
            right_n = len(unions[right])
            pairs.append(
                {
                    "left": left,
                    "right": right,
                    "shared": len(both),
                    "smaller": left_n if left_n <= right_n else right_n,
                    "only_left": len(left_only),
                    "only_right": len(right_only),
                    "left_only": _few(left_only),
                    "right_only": _few(right_only),
                }
            )
    pairs.sort(
        key=lambda item: (
            -_share(item),
            -int(item["shared"]),
            str(item["left"]).casefold(),
            str(item["right"]).casefold(),
        )
    )
    slug_of = [str(column.get("slug") or "") for column in columns]
    op_of = [str(column.get("operator") or "") for column in columns]
    pattern_counts: dict[str, dict[tuple[str, ...], int]] = {name: {} for name in operators}
    solo_patterns: dict[str, dict[tuple[str, ...], list[str]]] = {name: {} for name in operators}
    counts = [0] * len(columns)
    held: list[set[str]] = [set() for _ in columns]
    subject_of: dict[str, str] = {}
    for row in rows:
        sha = row.get("sha256")
        listed = row.get("listed")
        if isinstance(sha, str):
            subject = row.get("subject")
            if isinstance(subject, str):
                subject_of[sha] = subject
        if not isinstance(listed, list):
            continue
        seen: dict[str, list[str]] = {}
        for index in listed:
            if (
                not isinstance(index, int)
                or isinstance(index, bool)
                or not 0 <= index < len(counts)
            ):
                continue
            counts[index] += 1
            if isinstance(sha, str):
                held[index].add(sha)
            name = op_of[index]
            if name in pattern_counts:
                seen.setdefault(name, []).append(slug_of[index])
        for name, slugs in seen.items():
            key = tuple(sorted(slugs))
            pattern_counts[name][key] = pattern_counts[name].get(key, 0) + 1
            if isinstance(sha, str) and sha in solo.get(name, set()):
                solo_patterns[name].setdefault(key, []).append(sha)
    groups, group_pairs = _same_lists(columns, held, subject_of)
    distinct: dict[str, int] = {}
    for group in groups:
        operator = group.get("operator")
        if isinstance(operator, str):
            distinct[operator] = distinct.get(operator, 0) + 1
    containments = _containments(pairs)
    return {
        "logs": [
            {
                "i": column.get("i"),
                "operator": column.get("operator", ""),
                "slug": column.get("slug", ""),
                "description": column.get("description", ""),
                "state": column.get("state", ""),
                "certificates": count,
            }
            for column, count in zip(columns, counts, strict=True)
        ],
        "operators": [
            {
                "name": name,
                "logs": per_operator[name],
                "certificates": len(unions[name]),
                "distinct_lists": distinct.get(name, 0),
                "on_every_list": on_every[name],
                "on_some_lists": on_some[name],
                "on_one_list": on_one[name],
                "only_this_operator": only_here[name],
                "solo": _solo(solo[name], solo_patterns[name], subject_of),
                "depths": [
                    {"lists": lists, "certificates": count}
                    for lists, count in sorted(
                        depths[name].items(), key=lambda item: (-item[1], -item[0])
                    )
                ],
                "patterns": [
                    {"certificates": count, "logs": list(slugs)}
                    for slugs, count in sorted(
                        pattern_counts[name].items(), key=lambda item: (-item[1], item[0])
                    )[:3]
                ],
            }
            for name in ordered
        ],
        "containments": containments,
        "gaps": _gaps(pairs, subject_of, containments),
        "within": _within(group_pairs, groups, subject_of),
        "cohorts": _cohorts(rows, subject_of),
        "pairs": pairs,
        "groups": groups,
        "group_pairs": group_pairs,
    }


_GAP = 6
_NEAR = 13
_SOLO_NAME = 12
_PATTERN_NAME = 8


def _few(certs: Set[str]) -> list[str]:
    """The certificates, when there are few enough to name. A longer difference stays a count."""
    if len(certs) < 1 or len(certs) > _NEAR:
        return []
    return sorted(certs)


def _solo(
    shas: set[str],
    patterns: Mapping[tuple[str, ...], list[str]],
    subject_of: Mapping[str, str],
) -> dict[str, Any]:
    """Certificates one operator includes and every other operator does not.

    A set of at most twelve is named. A longer set keeps its largest log
    patterns as counts, and names a pattern of at most eight.
    """
    certificates = _named(sorted(shas), subject_of) if 0 < len(shas) <= _SOLO_NAME else []
    ranked = sorted(patterns.items(), key=lambda item: (-len(item[1]), item[0]))
    shown: list[dict[str, Any]] = []
    for slugs, certs in ranked:
        small = 0 < len(certs) <= _PATTERN_NAME
        if len(shown) >= 3 and not small:
            continue
        if len(shown) >= 5:
            break
        row: dict[str, Any] = {"certificates": len(certs), "logs": list(slugs)}
        if small:
            row["named"] = _named(sorted(certs), subject_of)
        shown.append(row)
    return {"certificates": certificates, "patterns": shown}


def _share(item: Mapping[str, Any]) -> float:
    smaller = item.get("smaller")
    shared = item.get("shared")
    if (
        isinstance(smaller, bool)
        or not isinstance(smaller, int)
        or smaller <= 0
        or isinstance(shared, bool)
        or not isinstance(shared, int)
    ):
        return 0.0
    return shared / smaller


def _containments(pairs: Sequence[Mapping[str, Any]]) -> list[dict[str, Any]]:
    """Operators whose captured certificates are included in other operators' lists."""
    held: dict[str, list[str]] = {}
    size: dict[str, int] = {}
    for item in pairs:
        shared = item.get("shared")
        only_left = item.get("only_left")
        only_right = item.get("only_right")
        left = item.get("left")
        right = item.get("right")
        if (
            not isinstance(left, str)
            or not isinstance(right, str)
            or isinstance(shared, bool)
            or not isinstance(shared, int)
            or shared < 1
            or isinstance(only_left, bool)
            or not isinstance(only_left, int)
            or isinstance(only_right, bool)
            or not isinstance(only_right, int)
        ):
            continue
        if only_left == 0 and only_right > 0:
            inner, outer = left, right
        elif only_right == 0 and only_left > 0:
            inner, outer = right, left
        else:
            continue
        held.setdefault(inner, []).append(outer)
        size[inner] = shared
    rows: list[dict[str, Any]] = [
        {"name": name, "certificates": size[name], "inside": sorted(outers, key=str.casefold)}
        for name, outers in held.items()
    ]
    rows.sort(key=lambda item: (-len(item["inside"]), str(item["name"]).casefold()))
    inside = {str(row["name"]): row["inside"] for row in rows}
    for row in rows:
        outers = row["inside"]
        row["direct"] = [
            outer
            for outer in outers
            if not any(outer in inside.get(middle, ()) for middle in outers if middle != outer)
        ]
    return rows


def _gaps(
    pairs: Sequence[Mapping[str, Any]],
    subject_of: Mapping[str, str],
    containments: Sequence[Mapping[str, Any]],
) -> dict[str, list[dict[str, Any]]]:
    """Differences small enough to name.

    `added` is the next operator's copy of a list plus at most six certificates.
    A copy that only holds the list because it holds that next list is not
    repeated.     `short` is a list that would be included in another except for
    at most six certificates, while the other list still has more than that.
    `near` is the same shape for seven to thirteen certificates beside a
    longer list. `apart` is two overlapping lists that each have at most six
    certificates the other does not.
    """
    direct: dict[str, set[str]] = {}
    for row in containments:
        name = row.get("name")
        outers = row.get("direct")
        if isinstance(name, str) and isinstance(outers, list):
            direct[name] = {outer for outer in outers if isinstance(outer, str)}
    added: list[dict[str, Any]] = []
    short: list[dict[str, Any]] = []
    apart: list[dict[str, Any]] = []
    near: list[dict[str, Any]] = []
    for item in pairs:
        left = item.get("left")
        right = item.get("right")
        only_left = item.get("only_left")
        only_right = item.get("only_right")
        shared = item.get("shared")
        if (
            not isinstance(left, str)
            or not isinstance(right, str)
            or isinstance(only_left, bool)
            or not isinstance(only_left, int)
            or isinstance(only_right, bool)
            or not isinstance(only_right, int)
            or isinstance(shared, bool)
            or not isinstance(shared, int)
            or shared < 1
        ):
            continue
        left_named = _named(item.get("left_only"), subject_of)
        right_named = _named(item.get("right_only"), subject_of)
        if only_right == 0 and 0 < only_left <= _GAP and left in direct.get(right, set()):
            added.append(
                {
                    "inner": right,
                    "outer": left,
                    "added": only_left,
                    "certificates": left_named,
                }
            )
        elif only_left == 0 and 0 < only_right <= _GAP and right in direct.get(left, set()):
            added.append(
                {
                    "inner": left,
                    "outer": right,
                    "added": only_right,
                    "certificates": right_named,
                }
            )
        elif 0 < only_left <= _GAP and 0 < only_right <= _GAP:
            apart.append(
                {
                    "left": left,
                    "right": right,
                    "only_left": only_left,
                    "only_right": only_right,
                    "left_only": left_named,
                    "right_only": right_named,
                }
            )
        elif 0 < only_left <= _GAP and only_right > _GAP:
            short.append(
                {
                    "name": left,
                    "other": right,
                    "missing": only_left,
                    "other_extra": only_right,
                    "certificates": left_named,
                }
            )
        elif 0 < only_right <= _GAP and only_left > _GAP:
            short.append(
                {
                    "name": right,
                    "other": left,
                    "missing": only_right,
                    "other_extra": only_left,
                    "certificates": right_named,
                }
            )
        elif _GAP < only_left <= _NEAR and only_right > _NEAR:
            near.append(
                {
                    "name": left,
                    "other": right,
                    "missing": only_left,
                    "other_extra": only_right,
                    "certificates": left_named,
                }
            )
        elif _GAP < only_right <= _NEAR and only_left > _NEAR:
            near.append(
                {
                    "name": right,
                    "other": left,
                    "missing": only_right,
                    "other_extra": only_left,
                    "certificates": right_named,
                }
            )
    added.sort(key=lambda item: (int(item["added"]), str(item["inner"]).casefold()))
    short.sort(key=lambda item: (int(item["missing"]), str(item["name"]).casefold()))
    near.sort(key=lambda item: (int(item["missing"]), str(item["name"]).casefold()))
    apart.sort(
        key=lambda item: (
            int(item["only_left"]) + int(item["only_right"]),
            str(item["left"]).casefold(),
        )
    )
    return {"added": added, "short": short, "apart": apart, "near": near}


def _named(shas: object, subject_of: Mapping[str, str]) -> list[dict[str, str]]:
    if not isinstance(shas, list):
        return []
    named = [
        {"sha256": sha, "subject": subject_of.get(sha, "")}
        for sha in shas
        if isinstance(sha, str) and len(sha) == 64
    ]
    named.sort(key=lambda item: (item["subject"].casefold(), item["sha256"]))
    return named


def _same_lists(
    columns: Sequence[Mapping[str, Any]],
    held: Sequence[set[str]],
    subject_of: Mapping[str, str],
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Logs that carry the same certificate set, and how those sets overlap.

    Two logs in one group include the same certificates. A pair records that
    overlap inside one operator. When one side is a single certificate, its
    subject is kept so the page can name it.
    """
    buckets: dict[tuple[str, frozenset[str]], list[str]] = {}
    order: list[tuple[str, frozenset[str]]] = []
    for column, certs in zip(columns, held, strict=True):
        operator = str(column.get("operator") or "")
        key = (operator, frozenset(certs))
        slug = str(column.get("slug") or "")
        if key not in buckets:
            order.append(key)
            buckets[key] = []
        buckets[key].append(slug)
    groups: list[dict[str, Any]] = []
    sets: list[frozenset[str]] = []
    for operator, group_certs in order:
        slugs = sorted(buckets[(operator, group_certs)])
        groups.append(
            {
                "operator": operator,
                "certificates": len(group_certs),
                "slug": slugs[0] if slugs else "",
                "logs": slugs,
            }
        )
        sets.append(group_certs)
    by_operator: dict[str, list[int]] = {}
    for index, group in enumerate(groups):
        by_operator.setdefault(str(group["operator"]), []).append(index)
    group_pairs: list[dict[str, Any]] = []
    for indexes in by_operator.values():
        for left_at, left_index in enumerate(indexes):
            for right_index in indexes[left_at + 1 :]:
                larger, smaller = left_index, right_index
                left_set, right_set = sets[larger], sets[smaller]
                if len(right_set) > len(left_set):
                    larger, smaller = smaller, larger
                    left_set, right_set = right_set, left_set
                only_left = left_set - right_set
                only_right = right_set - left_set
                group_pairs.append(
                    {
                        "operator": groups[larger]["operator"],
                        "left": groups[larger]["slug"],
                        "right": groups[smaller]["slug"],
                        "shared": len(left_set & right_set),
                        "only_left": len(only_left),
                        "only_right": len(only_right),
                        "left_only": _few(only_left),
                        "right_only": _few(only_right),
                        "only_left_sha256": _lone_sha(only_left),
                        "only_right_sha256": _lone_sha(only_right),
                        "only_left_subject": _lone_subject(only_left, subject_of),
                        "only_right_subject": _lone_subject(only_right, subject_of),
                    }
                )
    group_pairs.sort(
        key=lambda item: (
            0 if item["only_left"] == 0 or item["only_right"] == 0 else 1,
            -int(item["shared"]),
            str(item["left"]),
            str(item["right"]),
        )
    )
    return groups, group_pairs


def _within(
    group_pairs: Sequence[Mapping[str, Any]],
    groups: Sequence[Mapping[str, Any]],
    subject_of: Mapping[str, str],
) -> dict[str, list[dict[str, Any]]]:
    """Differences of at most thirteen certificates inside one operator.

    A copied list names the certificates the larger list adds. Two short sides
    are both named. One short side beside a longer list is gathered by those
    certificates, so the same handful is not repeated for every opposing list.
    """
    logs_of: dict[tuple[str, str], list[str]] = {}
    for group in groups:
        operator = group.get("operator")
        slug = group.get("slug")
        logs = group.get("logs")
        if isinstance(operator, str) and isinstance(slug, str) and isinstance(logs, list):
            logs_of[(operator, slug)] = [item for item in logs if isinstance(item, str)]
    added: list[dict[str, Any]] = []
    both: list[dict[str, Any]] = []
    pending: dict[tuple[str, tuple[str, ...]], dict[str, Any]] = {}
    for item in group_pairs:
        operator = item.get("operator")
        left = item.get("left")
        right = item.get("right")
        left_n = item.get("only_left")
        right_n = item.get("only_right")
        if not isinstance(operator, str) or not isinstance(left, str) or not isinstance(right, str):
            continue
        if isinstance(left_n, bool) or not isinstance(left_n, int):
            continue
        if isinstance(right_n, bool) or not isinstance(right_n, int):
            continue
        left_sha = item.get("left_only") if isinstance(item.get("left_only"), list) else []
        right_sha = item.get("right_only") if isinstance(item.get("right_only"), list) else []
        outer = logs_of.get((operator, left), [left])
        inner = logs_of.get((operator, right), [right])
        if right_n == 0 and 0 < left_n <= _NEAR:
            added.append(
                {
                    "operator": operator,
                    "outer": outer,
                    "inner": inner,
                    "added": left_n,
                    "certificates": _named(left_sha, subject_of),
                }
            )
            continue
        if 0 < left_n <= _NEAR and 0 < right_n <= _NEAR:
            both.append(
                {
                    "operator": operator,
                    "left": outer,
                    "right": inner,
                    "only_left": left_n,
                    "only_right": right_n,
                    "left_only": _named(left_sha, subject_of),
                    "right_only": _named(right_sha, subject_of),
                }
            )
            continue
        if 0 < left_n <= _NEAR < right_n:
            short_sha, holder, other, extra = left_sha, outer, inner, right_n
        elif 0 < right_n <= _NEAR < left_n:
            short_sha, holder, other, extra = right_sha, inner, outer, left_n
        else:
            continue
        if not short_sha:
            continue
        key = (operator, tuple(sha for sha in short_sha if isinstance(sha, str)))
        slot = pending.get(key)
        if slot is None:
            slot = {"operator": operator, "shas": list(key[1]), "holders": [], "others": []}
            pending[key] = slot
        if holder not in slot["holders"]:
            slot["holders"].append(holder)
        match = next(
            (row for row in slot["others"] if row["logs"] == other),
            None,
        )
        if match is None:
            slot["others"].append({"logs": other, "extra": extra})
        elif extra < match["extra"]:
            match["extra"] = extra
    sides: list[dict[str, Any]] = []
    for slot in pending.values():
        others = sorted(slot["others"], key=lambda row: (int(row["extra"]), row["logs"]))
        sides.append(
            {
                "operator": slot["operator"],
                "holders": slot["holders"],
                "certificates": _named(slot["shas"], subject_of),
                "others": others,
            }
        )
    added.sort(key=lambda row: (int(row["added"]), str(row["operator"]).casefold()))
    both.sort(
        key=lambda row: (
            int(row["only_left"]) + int(row["only_right"]),
            str(row["operator"]).casefold(),
        )
    )
    sides.sort(key=lambda row: (len(row["certificates"]), str(row["operator"]).casefold()))
    return {"added": added, "both": both, "sides": sides}


_COHORT = 12
_ORG_TOP = 4


def _cohorts(
    rows: Sequence[Mapping[str, Any]], subject_of: Mapping[str, str]
) -> dict[str, list[dict[str, Any]]]:
    """Certificates included by exactly two operators, or exactly three.

    A set of at most twelve is named. A longer set keeps the organizations
    that appear most often.
    """
    buckets: dict[tuple[str, ...], list[str]] = {}
    for row in rows:
        width = row.get("operators")
        by_operator = row.get("by_operator")
        sha = row.get("sha256")
        if width not in (2, 3) or not isinstance(by_operator, Mapping) or not isinstance(sha, str):
            continue
        names = tuple(
            sorted((name for name in by_operator if isinstance(name, str)), key=str.casefold)
        )
        if len(names) != width:
            continue
        buckets.setdefault(names, []).append(sha)
    named: list[dict[str, Any]] = []
    counted: list[dict[str, Any]] = []
    for names, shas in sorted(buckets.items(), key=lambda item: (-len(item[1]), item[0])):
        record: dict[str, Any] = {"operators": list(names), "certificates": len(shas)}
        if len(shas) <= _COHORT:
            record["named"] = _named(sorted(shas), subject_of)
            named.append(record)
        else:
            record["organizations"] = _top_orgs(shas, subject_of)
            counted.append(record)
    return {"named": named, "counted": counted}


def _top_orgs(shas: Sequence[str], subject_of: Mapping[str, str]) -> list[dict[str, Any]]:
    counts: dict[str, int] = {}
    for sha in shas:
        organization = _organization(subject_of.get(sha, ""))
        if organization:
            counts[organization] = counts.get(organization, 0) + 1
    ranked = sorted(counts.items(), key=lambda item: (-item[1], item[0].casefold()))
    return [{"organization": name, "certificates": count} for name, count in ranked[:_ORG_TOP]]


def _organization(subject: str) -> str:
    """The first O= attribute of an RFC 4514 subject. An escaped comma stays inside it."""
    parts: list[str] = []
    current: list[str] = []
    escaped = False
    for char in subject:
        if escaped:
            current.append(char)
            escaped = False
            continue
        if char == "\\":
            escaped = True
            continue
        if char == ",":
            parts.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    parts.append("".join(current).strip())
    for part in parts:
        if part.startswith("O="):
            return part[2:]
    return ""


def _lone_sha(certs: Set[str]) -> str:
    if len(certs) != 1:
        return ""
    return next(iter(certs))


def _lone_subject(certs: Set[str], subject_of: Mapping[str, str]) -> str:
    sha = _lone_sha(certs)
    if sha == "":
        return ""
    return subject_of.get(sha, "")


def across_logs(sha256: str, logs: Sequence[Mapping[str, Any]]) -> dict[str, Any] | None:
    """One certificate against every captured list, grouped by operator.

    None when no captured list includes `sha256`. `included` is list membership.
    A false value means that captured list does not include the certificate.
    """
    if _HEX64.fullmatch(sha256) is None:
        return None
    groups: dict[str, list[dict[str, Any]]] = {}
    for log in logs:
        certs = log.get("certificates")
        if isinstance(certs, str) or not isinstance(certs, Sequence | Set):
            continue
        operator = _label(log.get("operator"))
        included = sha256 in certs
        groups.setdefault(operator, []).append(
            {
                "slug": _text(log.get("slug")),
                "description": _text(log.get("description")),
                "state": _text(log.get("state")),
                "log_id": _text(log.get("log_id")),
                "included": included,
            }
        )
    if not groups or not any(item["included"] for members in groups.values() for item in members):
        return None
    operators: list[dict[str, Any]] = []
    including_operators = 0
    including_logs = 0
    for name in sorted(groups, key=str.casefold):
        members = sorted(groups[name], key=lambda item: (item["slug"], item["log_id"]))
        count = sum(1 for item in members if item["included"])
        including_logs += count
        if count:
            including_operators += 1
        operators.append({"name": name, "including": count, "logs": members})
    return {
        "schema": "certledger.root-detail/1",
        "may_claim_absent": False,
        "sha256": sha256,
        "operators_including": including_operators,
        "logs_including": including_logs,
        "operators": operators,
    }


def load_root_view(path: Path) -> dict[str, Any]:
    """Logs, certificate paths, and the operator matrix for an anchor index.

    `matrix` is None until `fill_subjects` runs. A missing or unreadable index
    is an empty view.
    """
    try:
        document = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        document = {}
    captures = document.get("captures") if isinstance(document, Mapping) else None
    logs = logs_from_captures(captures)
    paths = _der_paths(path.parent, logs)
    return {
        "listed": {str(log["log_id"]): log["certificates"] for log in logs},
        "logs": logs,
        "paths": paths,
        "subjects": {},
        "matrix": None,
    }


def fill_subjects(view: dict[str, Any]) -> dict[str, Any]:
    """Parse each distinct certificate once and store the operator matrix on `view`."""
    if isinstance(view.get("matrix"), Mapping):
        return view
    paths = view.get("paths")
    subjects: dict[str, str] = {}
    spkis: dict[str, str] = {}
    if isinstance(paths, Mapping):
        for sha, der_path in paths.items():
            if not isinstance(sha, str) or not isinstance(der_path, Path):
                continue
            try:
                der = der_path.read_bytes()
            except OSError:
                continue
            subject, spki = describe_certificate(der)
            subjects[sha] = subject
            spkis[sha] = spki
    logs = view.get("logs")
    view["subjects"] = subjects
    view["spkis"] = spkis
    view["matrix"] = matrix(logs if isinstance(logs, Sequence) else (), subjects)
    return view


def subject_text(der: bytes) -> str:
    """RFC 4514 subject, or empty when the bytes do not frame a certificate."""
    subject, _spki = describe_certificate(der)
    return subject


def describe_certificate(der: bytes) -> tuple[str, str]:
    """Subject in RFC 4514 form, and the SHA-256 of SubjectPublicKeyInfo.

    Either string is empty when that part does not parse.
    """
    parsed = _parse_certificate(der)
    if parsed is None:
        return "", ""
    return _subject_of(parsed), _spki_of(parsed)


def different_subjects(
    subjects: Mapping[str, str], spkis: Mapping[str, str]
) -> list[dict[str, Any]]:
    """Accepted-root certificates that share a key and differ in subject.

    A key whose certificates all carry the same subject is omitted. Each row
    lists one certificate per distinct subject.
    """
    grouped: dict[str, list[tuple[str, str]]] = {}
    for sha, spki in spkis.items():
        if not isinstance(sha, str) or not isinstance(spki, str) or len(spki) != 64:
            continue
        subject = subjects.get(sha, "")
        if not isinstance(subject, str):
            subject = ""
        grouped.setdefault(spki, []).append((sha, subject))
    rows: list[dict[str, Any]] = []
    for spki, members in grouped.items():
        seen: set[str] = set()
        certificates: list[dict[str, str]] = []
        for sha, subject in sorted(members, key=lambda item: (item[1].casefold(), item[0])):
            if subject in seen:
                continue
            seen.add(subject)
            certificates.append({"sha256": sha, "subject": subject})
        if len(seen) < 2:
            continue
        rows.append({"subject_spki_sha256": spki, "certificates": certificates})
    rows.sort(
        key=lambda item: (
            -len(item["certificates"]),
            str(item["subject_spki_sha256"]),
        )
    )
    return rows


def _parse_certificate(der: bytes) -> Any:
    for strict in (True, False):
        try:
            return parse_certificate(der, der=strict, lenient_values=True)
        except Asn1Error:
            continue
    return None


def _subject_of(parsed: Any) -> str:
    subject = getattr(parsed, "subject", None)
    render = getattr(subject, "rfc4514", None)
    if not callable(render):
        return ""
    try:
        text = render()
    except (Asn1Error, ValueError, UnicodeError):
        return ""
    return text if isinstance(text, str) else ""


def _spki_of(parsed: Any) -> str:
    info = getattr(parsed, "subject_public_key_info", None)
    if not isinstance(info, bytes) or info == b"":
        return ""
    return hashlib.sha256(info).hexdigest()


def _der_paths(anchors: Path, logs: Sequence[Mapping[str, Any]]) -> dict[str, Path]:
    found: dict[str, Path] = {}
    for log in logs:
        slug = log.get("slug")
        url = log.get("url")
        certs = log.get("certificates")
        if not isinstance(slug, str) or not isinstance(url, str):
            continue
        if isinstance(certs, str) or not isinstance(certs, Sequence | Set):
            continue
        stem = "get-roots-" + hashlib.sha256(url.encode()).hexdigest()[:10]
        folder = anchors / slug / stem
        for sha in certs:
            if not isinstance(sha, str) or sha in found:
                continue
            der_path = folder / f"{sha}.der"
            if der_path.is_file():
                found[sha] = der_path
    return found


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


def _text(value: object) -> str:
    if not isinstance(value, str):
        return ""
    return value.strip()


def _label(value: object) -> str:
    text = _text(value)
    return text or "(unnamed)"
