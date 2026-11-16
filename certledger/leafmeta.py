"""`certledger.leaf-shard-meta/1`: the provenance that travels beside every leaf-corpus shard.

The weak-key screener (emitm's `gpu_leaf_scan.py`) reads shards of keys, never certificates, and needs to know what
each shard covers before a negative result means anything. Its handoff asks for collected_at, logs[], segments[],
curve_counts, total_leaves, distinct_keys and the tool that wrote the shard. Its data directory's README names a
`.meta.json` per segment but defines no fields, so the schema is certledger's (`cl.leaf-corpus`,
`docs/leaf-shard-meta-1.md`). The README's binding rules shape it:

- **Written once.** A meta is never edited. A correction is a new meta with a new `written_utc` whose `supersedes`
  names the SHA-256 of the meta it replaces.
- **Hashes before names.** The shard, the sources sidecar and every log are identified by digest first; a file name
  or a URL is a label beside the digest, never instead of it.
- **Hashes and counts.** A meta carries digests and counts only: no certificate, no key, no DER. Which certificates
  carried a key is in the sources sidecar, which stays in the local data directory with the shard.

What the meta must make impossible is a shard that silently claims more than it holds. So the counts are checked
against each other (every distinct key is counted under exactly one curve or one unscreenable class), every segment
lies inside the signed head it was read under, and a segment is `complete` only when it says the stored leaves hashed
to that head's root - the same derivation `walk.py` and `coverage.py` use. A shard of keys the screener cannot read
(P-521, RSA, compressed points, unnamed curves) says so in `unscreenable`, so no coverage report can count it as
screened.

This module defines and validates the meta. It does not write shards: the record layout waits on the owner
(HARVEST-PLAN.md, "Leaf collection for weak-key screening").
"""

from __future__ import annotations

import datetime
import json
import re
from collections.abc import Mapping
from typing import Any

__all__ = ["CURVES", "FORMATS", "SCHEMA", "UNSCREENABLE", "render", "validate"]

SCHEMA = "certledger.leaf-shard-meta/1"
FORMATS = ("records", "pem")
#: Curves a record shard may hold, named as asn1core's `key_material` names them.
CURVES = ("P-256", "P-384")
#: Key classes the screener cannot read; they live in PEM shards only and are never counted as screened.
UNSCREENABLE = ("P-521", "rsa", "compressed", "unknown-curve", "other")

_HEX64 = re.compile(r"[0-9a-f]{64}")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_TOP = frozenset(
    {
        "schema",
        "written_utc",
        "supersedes",
        "shard",
        "sources",
        "tool",
        "collected_at",
        "logs",
        "segments",
        "window",
        "issuer",
        "curve_counts",
        "unscreenable",
        "total_leaves",
        "distinct_keys",
        "ca_certificates",
        "limits",
    }
)
_FILE_KEYS = frozenset({"sha256", "bytes", "name"})
_SHARD_KEYS = _FILE_KEYS | {"format"}
_TOOL_KEYS = frozenset({"name", "version", "command"})
_COLLECTED_KEYS = frozenset({"first_utc", "last_utc"})
_LOG_KEYS = frozenset({"log_id", "url"})
_SEGMENT_KEYS = frozenset({"log_id", "start", "end", "head", "complete"})
_HEAD_KEYS = frozenset({"tree_size", "root_hash", "timestamp_ms"})
_WINDOW_KEYS = frozenset({"not_before_from", "not_before_to"})
_ISSUER_KEYS = frozenset({"spki_sha256", "authenticated"})


def render(doc: Mapping[str, Any]) -> str:
    """Byte-stable text: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def _int(value: object) -> int | None:
    """`value` as a non-negative integer, or None: a bool is not a count."""
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _count(value: object) -> bool:
    return _int(value) is not None


def _hex(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _text(value: object) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _stamp(value: object) -> datetime.datetime | None:
    if not isinstance(value, str) or not _STAMP.fullmatch(value):
        return None
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.UTC)
    except ValueError:
        return None


def _unknown(where: str, value: Mapping[str, Any], allowed: frozenset[str]) -> list[str]:
    return [
        f"{where}: unknown key {key!r}" for key in sorted(map(str, value)) if key not in allowed
    ]


def _file(where: str, value: object, allowed: frozenset[str]) -> list[str]:
    if not isinstance(value, dict):
        return [f"{where} is not an object"]
    problems = _unknown(where, value, allowed)
    if not _hex(value.get("sha256")):
        problems.append(f"{where}.sha256 is not 64 lowercase hex digits: hashes come before names")
    if not _count(value.get("bytes")):
        problems.append(f"{where}.bytes is not a non-negative integer")
    if "name" in value and not _text(value["name"]):
        problems.append(f"{where}.name is present but empty")
    return problems


def validate(doc: Any) -> list[str]:
    """Every way `doc` is not a well-formed `certledger.leaf-shard-meta/1`; an empty list means it is.

    Hostile input never raises. Unknown keys are refused, so a field such as `verdict` or `no_weak_keys` cannot ride
    along: a meta states coverage and counts, never a finding.
    """
    if not isinstance(doc, Mapping):
        return [f"document is {type(doc).__name__}, not an object"]
    if doc.get("schema") != SCHEMA:
        return [f"schema is {doc.get('schema')!r}, not {SCHEMA!r}"]
    problems = _unknown("document", doc, _TOP)
    written = _stamp(doc.get("written_utc"))
    if written is None:
        problems.append("written_utc is not YYYY-MM-DDTHH:MM:SSZ")
    supersedes = doc.get("supersedes")
    if supersedes is not None and not _hex(supersedes):
        problems.append("supersedes is neither null nor the SHA-256 of the meta it replaces")
    shard = doc.get("shard")
    problems.extend(_file("shard", shard, _SHARD_KEYS))
    shard_format = shard.get("format") if isinstance(shard, dict) else None
    if shard_format not in FORMATS:
        problems.append(f"shard.format {shard_format!r} is not one of {FORMATS}")
    problems.extend(_file("sources", doc.get("sources"), _FILE_KEYS))
    problems.extend(_check_tool(doc.get("tool")))
    problems.extend(_check_collected(doc.get("collected_at"), written))
    log_ids, log_problems = _check_logs(doc.get("logs"))
    problems.extend(log_problems)
    problems.extend(_check_segments(doc.get("segments"), log_ids))
    problems.extend(_check_window(doc.get("window")))
    problems.extend(_check_issuer(doc.get("issuer")))
    problems.extend(_check_counts(doc, shard_format))
    limits = doc.get("limits")
    if not isinstance(limits, list) or not limits or not all(_text(item) for item in limits):
        problems.append("limits is not a non-empty list of strings")
    return problems


def _check_tool(tool: object) -> list[str]:
    if not isinstance(tool, dict):
        return ["tool is not an object"]
    problems = _unknown("tool", tool, _TOOL_KEYS)
    for name in ("name", "version", "command"):
        if not _text(tool.get(name)):
            problems.append(
                f"tool.{name} is missing or empty: a file whose provenance does not name the command that "
                "wrote it is not evidence"
            )
    return problems


def _check_collected(value: object, written: datetime.datetime | None) -> list[str]:
    if not isinstance(value, dict):
        return ["collected_at is not an object"]
    problems = _unknown("collected_at", value, _COLLECTED_KEYS)
    first, last = _stamp(value.get("first_utc")), _stamp(value.get("last_utc"))
    if first is None or last is None:
        problems.append("collected_at.first_utc and last_utc must both be YYYY-MM-DDTHH:MM:SSZ")
    elif first > last:
        problems.append("collected_at.first_utc is after last_utc")
    elif written is not None and last > written:
        problems.append(
            "collected_at.last_utc is after written_utc: a meta cannot describe a later collection"
        )
    return problems


def _check_logs(logs: object) -> tuple[set[str], list[str]]:
    if not isinstance(logs, list) or not logs:
        return set(), [
            'logs is not a non-empty list: "all of CT" is not reproducible, name the logs'
        ]
    problems: list[str] = []
    seen: set[str] = set()
    for index, log in enumerate(logs):
        where = f"logs[{index}]"
        if not isinstance(log, dict):
            problems.append(f"{where} is not an object")
            continue
        problems.extend(_unknown(where, log, _LOG_KEYS))
        log_id = log.get("log_id")
        if not _hex(log_id):
            problems.append(f"{where}.log_id is not 64 lowercase hex digits")
            continue
        if log_id in seen:
            problems.append(f"{where}.log_id {log_id} is listed twice")
        seen.add(str(log_id))
        if not _text(log.get("url")):
            problems.append(f"{where}.url is missing or empty")
    return seen, problems


def _check_segments(segments: object, log_ids: set[str]) -> list[str]:
    if not isinstance(segments, list) or not segments:
        return ["segments is not a non-empty list: coverage must be checkable, not asserted"]
    problems: list[str] = []
    spans: dict[str, list[tuple[int, int]]] = {}
    for index, segment in enumerate(segments):
        where = f"segments[{index}]"
        if not isinstance(segment, dict):
            problems.append(f"{where} is not an object")
            continue
        problems.extend(_unknown(where, segment, _SEGMENT_KEYS))
        log_id = segment.get("log_id")
        if log_id not in log_ids:
            problems.append(f"{where}.log_id is not one of the logs listed")
        start, end = _int(segment.get("start")), _int(segment.get("end"))
        if start is None or end is None or end <= start:
            problems.append(f"{where}: start and end must be integers with 0 <= start < end")
            continue
        head = segment.get("head")
        if not isinstance(head, dict):
            problems.append(f"{where}.head is not an object: a segment is read under a signed head")
            continue
        problems.extend(_unknown(f"{where}.head", head, _HEAD_KEYS))
        size = _int(head.get("tree_size"))
        if size is None or not _hex(head.get("root_hash")) or not _count(head.get("timestamp_ms")):
            problems.append(f"{where}.head needs tree_size, a 64-hex root_hash and timestamp_ms")
        elif end > size:
            problems.append(f"{where} ends at {end}, past the head's tree_size {size}")
        if not isinstance(segment.get("complete"), bool):
            problems.append(f"{where}.complete is not a boolean")
        elif segment["complete"] and (start != 0 or end != size):
            problems.append(
                f"{where} says complete but covers [{start}, {end}) of a {size}-leaf tree: complete means the "
                "stored leaves 0..tree_size hashed to the head's root"
            )
        if isinstance(log_id, str):
            for other_start, other_end in spans.get(log_id, []):
                if start < other_end and other_start < end:
                    problems.append(f"{where} overlaps another segment of the same log")
            spans.setdefault(log_id, []).append((start, end))
    return problems


def _check_window(window: object) -> list[str]:
    if window is None:
        return []
    if not isinstance(window, dict):
        return ["window is neither null nor an object"]
    problems = _unknown("window", window, _WINDOW_KEYS)
    low, high = _stamp(window.get("not_before_from")), _stamp(window.get("not_before_to"))
    if low is None or high is None:
        problems.append("window needs not_before_from and not_before_to as YYYY-MM-DDTHH:MM:SSZ")
    elif low >= high:
        problems.append("window.not_before_from is not before not_before_to")
    return problems


def _check_issuer(issuer: object) -> list[str]:
    if issuer is None:
        return []
    if not isinstance(issuer, dict):
        return ["issuer is neither null nor an object"]
    problems = _unknown("issuer", issuer, _ISSUER_KEYS)
    if not _hex(issuer.get("spki_sha256")):
        problems.append("issuer.spki_sha256 is not 64 lowercase hex digits")
    if not isinstance(issuer.get("authenticated"), bool):
        problems.append(
            "issuer.authenticated must say whether a signature proved the issuer (attribution.py) or the "
            "unsigned chain only asserted it"
        )
    return problems


def _counts(where: str, value: object, allowed: tuple[str, ...]) -> tuple[int | None, list[str]]:
    if not isinstance(value, dict):
        return None, [f"{where} is not an object"]
    problems = [
        f"{where}: {key!r} is not one of {allowed}"
        for key in sorted(map(str, value))
        if key not in allowed
    ]
    total = 0
    for key, count in value.items():
        if not _count(count):
            problems.append(f"{where}[{key!r}] is not a non-negative integer")
        else:
            total += count
    return total, problems


def _check_counts(doc: Mapping[str, Any], shard_format: object) -> list[str]:
    screenable, problems = _counts("curve_counts", doc.get("curve_counts"), CURVES)
    unscreenable, more = _counts("unscreenable", doc.get("unscreenable"), UNSCREENABLE)
    problems.extend(more)
    distinct, total, cas = (
        _int(doc.get("distinct_keys")),
        _int(doc.get("total_leaves")),
        _int(doc.get("ca_certificates")),
    )
    for name, value in (
        ("distinct_keys", distinct),
        ("total_leaves", total),
        ("ca_certificates", cas),
    ):
        if value is None:
            problems.append(f"{name} is not a non-negative integer")
    if screenable is None or unscreenable is None or distinct is None or total is None:
        return problems
    if screenable + unscreenable != distinct:
        problems.append(
            f"curve_counts ({screenable}) plus unscreenable ({unscreenable}) is not distinct_keys ({distinct}): "
            "every key is counted under exactly one class"
        )
    if distinct > total:
        problems.append(f"distinct_keys ({distinct}) exceeds total_leaves ({total})")
    if cas is not None and cas > total:
        problems.append(f"ca_certificates ({cas}) exceeds total_leaves ({total})")
    if shard_format == "records" and unscreenable:
        problems.append(
            "a records shard holds unscreenable keys: P-521, RSA, compressed and unnamed-curve keys go to PEM shards"
        )
    return problems
