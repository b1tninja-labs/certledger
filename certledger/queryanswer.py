"""`cl.query-answer`: one answer over the stored prefix.

Callers pass a query and a `certledger.query-cover/1` coverage dict. They do not pass a
grade, and they cannot make an absence claim by setting a flag. This module derives the
grade. Every answer has `may_claim_absent` false. The embedded coverage copy has
`may_claim_absent` false, and every log in it has `complete` false, even when the caller
said otherwise. One stored prefix is one path. PLAN.md ("Public surface") is the reader
these answers serve. The tables they read are `certledger.query-index/1` in
`queryschema.py`.

Nothing here opens a socket or reads the process environment.
"""

from __future__ import annotations

import sqlite3
from collections.abc import Mapping
from typing import Any, TypeGuard

from .hostevidence import normalise_host
from .keyuse import canonical_eku, canonical_filter, canonical_usage
from .names import wildcard_parents
from .queryschema import ANSWER_SCHEMA, COVER_SCHEMA, GRADES, HIT_CAP, forbidden_strings

__all__ = [
    "HIT_KEYS",
    "LIMITS",
    "answer_eku",
    "answer_filter",
    "answer_identity",
    "answer_issuer",
    "answer_logs",
    "answer_name",
    "answer_serial",
    "answer_subject",
    "answer_usage",
    "validate",
]

#: Hit object keys, in the order an answer writes them.
HIT_KEYS: tuple[str, ...] = (
    "log_slug",
    "leaf_index",
    "identity",
    "entry_type",
    "issuer",
    "issuer_authenticated",
    "subject_spki_sha256",
    "serial",
    "subject_cn",
    "names",
    "match",
)

#: The only limit strings an answer may carry. They name the two bounds that withhold absence.
LIMITS: tuple[str, ...] = ("stored prefix only", "single path")

_KINDS = frozenset(
    {"identity", "issuer", "subject", "serial", "name", "logs", "usage", "eku", "filter"}
)
_DOC_KEYS = frozenset(
    {
        "schema",
        "query",
        "hits",
        "hit_count",
        "offset",
        "truncated",
        "coverage",
        "grade",
        "may_claim_absent",
        "limits",
    }
)
_QUERY_KEYS = frozenset({"kind", "value"})
_HIT_KEY_SET = frozenset(HIT_KEYS)
_HEX_DIGITS = frozenset("0123456789abcdef")

# Statements are literals. Values always travel as parameters.
_COUNT_BY_COLUMN = {
    "identity": "SELECT COUNT(*) FROM leaves WHERE identity = ?",
    "issuer": "SELECT COUNT(*) FROM leaves WHERE issuer = ?",
    "subject_spki": "SELECT COUNT(*) FROM leaves WHERE subject_spki = ?",
}
_SELECT_BY_COLUMN = {
    "identity": (
        "SELECT log_slug, leaf_index, identity, entry_type, issuer, "
        "issuer_authenticated, subject_spki, serial, subject_cn FROM leaves WHERE identity = ? "
        "ORDER BY log_slug, leaf_index LIMIT ? OFFSET ?"
    ),
    "issuer": (
        "SELECT log_slug, leaf_index, identity, entry_type, issuer, "
        "issuer_authenticated, subject_spki, serial, subject_cn FROM leaves WHERE issuer = ? "
        "ORDER BY log_slug, leaf_index LIMIT ? OFFSET ?"
    ),
    "subject_spki": (
        "SELECT log_slug, leaf_index, identity, entry_type, issuer, "
        "issuer_authenticated, subject_spki, serial, subject_cn FROM leaves WHERE subject_spki = ? "
        "ORDER BY log_slug, leaf_index LIMIT ? OFFSET ?"
    ),
}
_COUNT_SERIAL = "SELECT COUNT(*) FROM leaves WHERE serial = ?"
_SELECT_SERIAL = (
    "SELECT log_slug, leaf_index, identity, entry_type, issuer, "
    "issuer_authenticated, subject_spki, serial, subject_cn FROM leaves WHERE serial = ? "
    "ORDER BY log_slug, leaf_index LIMIT ? OFFSET ?"
)
_LEAVES_NAMED = (
    "SELECT l.log_slug, l.leaf_index FROM names AS n "
    "JOIN leaves AS l ON l.log_slug = n.log_slug AND l.leaf_index = n.leaf_index "
    "WHERE n.name = ?"
)
_SELECT_LEAF = (
    "SELECT log_slug, leaf_index, identity, entry_type, issuer, "
    "issuer_authenticated, subject_spki, serial, subject_cn FROM leaves "
    "WHERE log_slug = ? AND leaf_index = ?"
)
_SELECT_NAMES = "SELECT name FROM names WHERE log_slug = ? AND leaf_index = ?"
_COUNT_FLAG = "SELECT COUNT(*) FROM usage_flags WHERE flag = ?"
_SELECT_FLAG = (
    "SELECT l.log_slug, l.leaf_index, l.identity, l.entry_type, l.issuer, "
    "l.issuer_authenticated, l.subject_spki, l.serial, l.subject_cn FROM usage_flags AS u "
    "JOIN leaves AS l ON l.log_slug = u.log_slug AND l.leaf_index = u.leaf_index "
    "WHERE u.flag = ? ORDER BY l.log_slug, l.leaf_index LIMIT ? OFFSET ?"
)


def answer_identity(
    connection: sqlite3.Connection,
    identity: bytes,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """Leaves with this TBS identity.

    `identity` is 32 raw bytes, not hex text. The query value is lowercase hex when the
    length is 32. Any other length is grade `refused`, and the query value is `bytes.hex()`
    of the bytes that were passed.
    """
    return _answer_digest(
        connection,
        kind="identity",
        column="identity",
        blob=identity,
        coverage=coverage,
        offset=offset,
    )


def answer_issuer(
    connection: sqlite3.Connection,
    issuer: bytes,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """Leaves whose issuer column is this SPKI SHA-256.

    `issuer` is 32 raw bytes. The refusal rule is the same as `answer_identity`.
    """
    return _answer_digest(
        connection, kind="issuer", column="issuer", blob=issuer, coverage=coverage, offset=offset
    )


def answer_subject(
    connection: sqlite3.Connection,
    subject_spki: bytes,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """Leaves whose subject SPKI SHA-256 is `subject_spki`.

    `subject_spki` is 32 raw bytes. The refusal rule is the same as `answer_identity`.
    The hit field for this column is `subject_spki_sha256`.
    """
    return _answer_digest(
        connection,
        kind="subject",
        column="subject_spki",
        blob=subject_spki,
        coverage=coverage,
        offset=offset,
    )


def answer_serial(
    connection: sqlite3.Connection,
    serial_hex: str,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """Leaves whose `serial` column equals this hex text.

    A single leading ``0x`` or ``0X`` is removed and the rest is casefolded. Empty text and
    non-hex text are grade `refused`. Comparison against the column is exact, and the column
    is stored lowercase.
    """
    _use_rows(connection)
    serial, value = _serial_text(serial_hex)
    embedded = _embed_coverage(coverage)
    if serial is None:
        return _document(
            kind="serial",
            value=value,
            hits=[],
            hit_count=0,
            embedded=embedded,
            grade="refused",
            truncated=False,
        )
    hit_count = _count(connection, _COUNT_SERIAL, (serial,))
    rows = connection.execute(_SELECT_SERIAL, (serial, HIT_CAP, offset)).fetchall()
    hits = [_hit(connection, row, "exact") for row in rows]
    return _document(
        kind="serial",
        value=value,
        hits=hits,
        hit_count=hit_count,
        embedded=embedded,
        grade=_grade_for(hit_count, embedded, refused=False),
        truncated=_page_truncated(hit_count, offset),
        offset=offset,
    )


def answer_name(
    connection: sqlite3.Connection,
    host: str,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """Leaves that name `host`, exactly or through one wildcard parent.

    `normalise_host` decides whether the host is a reference name. On refusal the grade is
    `refused` and the query value is the original string. On success the query value is the
    reference name. Exact rows come from `names.name` equal to that reference. Wildcard rows
    come from each `wildcard_parents` name, excluding a leaf already in the exact set. The
    exclusion key is `(log_slug, leaf_index)`. `match` is `wildcard` only for those parent
    hits.
    """
    _use_rows(connection)
    embedded = _embed_coverage(coverage)
    if not isinstance(host, str):
        return _document(
            kind="name",
            value="",
            hits=[],
            hit_count=0,
            embedded=embedded,
            grade="refused",
            truncated=False,
        )
    reference, _reason = normalise_host(host)
    if reference is None:
        return _document(
            kind="name",
            value=host,
            hits=[],
            hit_count=0,
            embedded=embedded,
            grade="refused",
            truncated=False,
        )
    ranked = _name_leaves(connection, reference)
    chosen = ranked[offset : offset + HIT_CAP]
    hits: list[dict[str, Any]] = []
    for log_slug, leaf_index, match in chosen:
        row = connection.execute(_SELECT_LEAF, (log_slug, leaf_index)).fetchone()
        if row is None:
            continue
        hits.append(_hit(connection, row, match))
    hit_count = len(ranked)
    return _document(
        kind="name",
        value=reference,
        hits=hits,
        hit_count=hit_count,
        embedded=embedded,
        grade=_grade_for(hit_count, embedded, refused=False),
        truncated=_page_truncated(hit_count, offset),
        offset=offset,
    )


def answer_logs(coverage: Mapping[str, Any]) -> dict[str, Any]:
    """One row's worth of coverage, with no leaf hits and no read of the index.

    The query kind is `logs` and the value is empty. `hit_count` is the number of coverage
    logs. `hits` stays empty, and `truncated` stays false, because this count is not a clipped
    hit list. The grade is `observed` when any log has `stored_through` greater than zero, and
    `not-in-stored-prefix` otherwise.
    """
    embedded = _embed_coverage(coverage)
    logs = embedded["logs"]
    return _document(
        kind="logs",
        value="",
        hits=[],
        hit_count=len(logs),
        embedded=embedded,
        grade=_logs_grade(logs),
        truncated=False,
    )


def answer_usage(
    connection: sqlite3.Connection,
    bit: str,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """Leaves whose key usage asserts `bit`.

    `bit` is one of the names `KeyUsage.names` returns, such as `keyCertSign`.
    Anything else is grade `refused`.
    """
    flag = canonical_usage(bit) if isinstance(bit, str) else None
    value = bit if isinstance(bit, str) else ""
    return _answer_flag(
        connection, kind="usage", value=value, flag=flag, coverage=coverage, offset=offset
    )


def answer_eku(
    connection: sqlite3.Connection,
    purpose: str,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """Leaves whose extended key usage lists `purpose`.

    `purpose` is a short name (`codeSigning`) or a dotted KeyPurposeId. The query
    value is the short name when one is known, otherwise the OID. `anyExtendedKeyUsage`
    does not match `codeSigning`.
    """
    resolved = canonical_eku(purpose) if isinstance(purpose, str) else None
    if resolved is None:
        return _answer_flag(
            connection,
            kind="eku",
            value=purpose if isinstance(purpose, str) else "",
            flag=None,
            coverage=coverage,
            offset=offset,
        )
    flag, label = resolved
    return _answer_flag(
        connection, kind="eku", value=label, flag=flag, coverage=coverage, offset=offset
    )


def answer_filter(
    connection: sqlite3.Connection,
    name: str,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    """A named view: `subordinate-ca` or `code-signing`.

    `subordinate-ca` is `cA` plus `keyCertSign` on a certificate that is not
    self-issued. `code-signing` is the codeSigning extended key usage.
    """
    resolved = canonical_filter(name) if isinstance(name, str) else None
    if resolved is None:
        return _answer_flag(
            connection,
            kind="filter",
            value=name if isinstance(name, str) else "",
            flag=None,
            coverage=coverage,
            offset=offset,
        )
    flag, label = resolved
    return _answer_flag(
        connection, kind="filter", value=label, flag=flag, coverage=coverage, offset=offset
    )


def _answer_flag(
    connection: sqlite3.Connection,
    *,
    kind: str,
    value: str,
    flag: str | None,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    _use_rows(connection)
    embedded = _embed_coverage(coverage)
    if flag is None:
        return _document(
            kind=kind,
            value=value,
            hits=[],
            hit_count=0,
            embedded=embedded,
            grade="refused",
            truncated=False,
        )
    hit_count = _count(connection, _COUNT_FLAG, (flag,))
    rows = connection.execute(_SELECT_FLAG, (flag, HIT_CAP, offset)).fetchall()
    hits = [_hit(connection, row, "exact") for row in rows]
    return _document(
        kind=kind,
        value=value,
        hits=hits,
        hit_count=hit_count,
        embedded=embedded,
        grade=_grade_for(hit_count, embedded, refused=False),
        truncated=_page_truncated(hit_count, offset),
        offset=offset,
    )


def validate(doc: Any) -> list[str]:
    """Problems that keep `doc` from being a `certledger.query-answer/1` answer.

    An empty list means the document is acceptable. This function does not raise.
    """
    try:
        return _validate(doc)
    except Exception as exc:
        return [f"document could not be checked ({type(exc).__name__})"]


def _answer_digest(
    connection: sqlite3.Connection,
    *,
    kind: str,
    column: str,
    blob: object,
    coverage: Mapping[str, Any],
    offset: int = 0,
) -> dict[str, Any]:
    _use_rows(connection)
    accepted, value = _digest_query(blob)
    embedded = _embed_coverage(coverage)
    if accepted is None:
        return _document(
            kind=kind,
            value=value,
            hits=[],
            hit_count=0,
            embedded=embedded,
            grade="refused",
            truncated=False,
        )
    hit_count = _count(connection, _COUNT_BY_COLUMN[column], (accepted,))
    rows = connection.execute(_SELECT_BY_COLUMN[column], (accepted, HIT_CAP, offset)).fetchall()
    hits = [_hit(connection, row, "exact") for row in rows]
    return _document(
        kind=kind,
        value=value,
        hits=hits,
        hit_count=hit_count,
        embedded=embedded,
        grade=_grade_for(hit_count, embedded, refused=False),
        truncated=_page_truncated(hit_count, offset),
        offset=offset,
    )


def _digest_query(blob: object) -> tuple[bytes | None, str]:
    """Return `(accepted bytes, query text)`.

    The text is lowercase hex when `blob` is exactly 32 bytes. Any other length is refused,
    and the text is then `bytes.hex()` of the bytes that were passed.
    """
    raw = _as_bytes(blob)
    if raw is None:
        return None, ""
    if len(raw) == 32:
        return raw, raw.hex().lower()
    return None, raw.hex()


def _as_bytes(blob: object) -> bytes | None:
    if isinstance(blob, memoryview):
        return blob.tobytes()
    if isinstance(blob, bytearray):
        return bytes(blob)
    if isinstance(blob, bytes):
        return blob
    return None


def _serial_text(serial_hex: object) -> tuple[str | None, str]:
    """Return `(normalised serial, query text)`.

    The query text is the casefolded value with one leading ``0x`` removed, including when
    that value is refused. A non-string has an empty query text and is refused.
    """
    if not isinstance(serial_hex, str):
        return None, ""
    text = serial_hex.casefold()
    if text.startswith("0x"):
        text = text[2:]
    if _is_hex(text):
        return text, text
    return None, text


def _name_leaves(connection: sqlite3.Connection, reference: str) -> list[tuple[str, int, str]]:
    """Exact leaves, then wildcard-parent leaves not already matched exactly.

    The exclusion key is `(log_slug, leaf_index)`. Two parents that name the same leaf
    contribute one wildcard hit. The result is ordered by `(log_slug, leaf_index)`.
    """
    exact = _leaves_named(connection, reference)
    skip = set(exact)
    wildcard: list[tuple[str, int]] = []
    for parent in wildcard_parents(reference):
        for key in _leaves_named(connection, parent):
            if key in skip:
                continue
            skip.add(key)
            wildcard.append(key)
    ranked = [(log_slug, leaf_index, "exact") for log_slug, leaf_index in exact]
    ranked.extend((log_slug, leaf_index, "wildcard") for log_slug, leaf_index in wildcard)
    ranked.sort(key=lambda item: (item[0], item[1]))
    return ranked


def _leaves_named(connection: sqlite3.Connection, name: str) -> list[tuple[str, int]]:
    rows = connection.execute(_LEAVES_NAMED, (name,)).fetchall()
    found: dict[tuple[str, int], None] = {}
    for row in rows:
        log_slug = row["log_slug"]
        leaf_index = row["leaf_index"]
        if isinstance(log_slug, str) and _is_int(leaf_index):
            found.setdefault((log_slug, leaf_index), None)
    return list(found)


def _hit(connection: sqlite3.Connection, row: sqlite3.Row, match: str) -> dict[str, Any]:
    log_slug = row["log_slug"]
    leaf_index = row["leaf_index"]
    slug = log_slug if isinstance(log_slug, str) else ""
    index = leaf_index if _is_int(leaf_index) else 0
    serial = row["serial"]
    entry_type = row["entry_type"]
    return {
        "log_slug": slug,
        "leaf_index": index,
        "identity": _lower_hex(row["identity"]) or "",
        "entry_type": entry_type if isinstance(entry_type, str) else "",
        "issuer": _lower_hex(row["issuer"]),
        "issuer_authenticated": _flag(row["issuer_authenticated"]),
        "subject_spki_sha256": _lower_hex(row["subject_spki"]),
        "serial": serial if isinstance(serial, str) or serial is None else None,
        "subject_cn": _subject_cn(row["subject_cn"]),
        "names": _names(connection, slug, index),
        "match": match,
    }


def _subject_cn(value: object) -> str | None:
    if isinstance(value, str) and value:
        return value
    return None


def _names(connection: sqlite3.Connection, log_slug: str, leaf_index: int) -> list[str]:
    rows = connection.execute(_SELECT_NAMES, (log_slug, leaf_index)).fetchall()
    found = {row["name"] for row in rows if isinstance(row["name"], str)}
    return sorted(found)


def _lower_hex(value: object) -> str | None:
    if value is None:
        return None
    raw = _as_bytes(value)
    if raw is None:
        return None
    return raw.hex()


def _flag(value: object) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value != 0
    return False


def _count(connection: sqlite3.Connection, sql: str, params: tuple[object, ...]) -> int:
    row = connection.execute(sql, params).fetchone()
    if row is None:
        return 0
    value = row[0]
    if _is_int(value):
        return value
    return 0


def _grade_for(hit_count: int, coverage: Mapping[str, Any], *, refused: bool) -> str:
    """Derive the grade. The caller does not supply it.

    The order is fixed: a refused query, then any hit, then coverage state `not-walked`,
    then `none-seen-partial`. `may_claim_absent` and `complete` are not read.
    """
    if refused:
        return "refused"
    if hit_count > 0:
        return "observed"
    if coverage.get("state") == "not-walked":
        return "not-in-stored-prefix"
    return "none-seen-partial"


def _logs_grade(logs: list[Any]) -> str:
    """`observed` when any embedded log has a stored prefix, otherwise `not-in-stored-prefix`."""
    for row in logs:
        if not isinstance(row, Mapping):
            continue
        stored = row.get("stored_through")
        if _is_int(stored) and stored > 0:
            return "observed"
    return "not-in-stored-prefix"


def _embed_coverage(coverage: Mapping[str, Any]) -> dict[str, Any]:
    """Copy `coverage` and force the two flags this package is not allowed to raise.

    `may_claim_absent` becomes false. Every log's `complete` becomes false. A coverage value
    that is not a mapping is replaced with an empty `not-walked` cover, so the answer still
    has a coverage object.
    """
    if not isinstance(coverage, Mapping):
        return {
            "schema": COVER_SCHEMA,
            "state": "not-walked",
            "may_claim_absent": False,
            "logs": [],
        }
    embedded: dict[str, Any] = {}
    for key, value in coverage.items():
        if key == "logs":
            embedded["logs"] = _embed_logs(value)
        elif key == "may_claim_absent":
            embedded["may_claim_absent"] = False
        else:
            embedded[key] = value
    embedded["may_claim_absent"] = False
    if "logs" not in embedded:
        embedded["logs"] = []
    return embedded


def _embed_logs(value: object) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        return []
    logs: list[dict[str, Any]] = []
    for item in value:
        if not isinstance(item, Mapping):
            continue
        row = dict(item)
        row["complete"] = False
        if "may_claim_absent" in row:
            row["may_claim_absent"] = False
        logs.append(row)
    return logs


def _document(
    *,
    kind: str,
    value: str,
    hits: list[dict[str, Any]],
    hit_count: int,
    embedded: Mapping[str, Any],
    grade: str,
    truncated: bool,
    offset: int = 0,
) -> dict[str, Any]:
    return {
        "schema": ANSWER_SCHEMA,
        "query": {"kind": kind, "value": value},
        "hits": hits,
        "hit_count": hit_count,
        "offset": offset,
        "truncated": truncated,
        "coverage": dict(embedded),
        "grade": grade,
        "may_claim_absent": False,
        "limits": list(LIMITS),
    }


def _use_rows(connection: sqlite3.Connection) -> None:
    """Read columns by name. `queryschema.connect` already sets this factory."""
    if connection.row_factory is None:
        connection.row_factory = sqlite3.Row


def _page_truncated(hit_count: int, offset: int) -> bool:
    """True when another page of at most `HIT_CAP` hits starts after `offset`."""
    if offset >= hit_count:
        return False
    return offset + min(HIT_CAP, hit_count - offset) < hit_count


def _is_int(value: object) -> TypeGuard[int]:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_hex(value: object, length: int | None = None) -> bool:
    if not isinstance(value, str) or not value:
        return False
    if length is not None and len(value) != length:
        return False
    return all(character in _HEX_DIGITS for character in value)


def _validate(doc: Any) -> list[str]:
    if not isinstance(doc, Mapping):
        return ["document is not an object"]
    problems: list[str] = []
    problems.extend(
        f"unknown document key {key!r}" for key in sorted(map(str, doc)) if key not in _DOC_KEYS
    )
    if doc.get("schema") != ANSWER_SCHEMA:
        problems.append(f"schema is {doc.get('schema')!r}, not {ANSWER_SCHEMA}")
    if doc.get("limits") != list(LIMITS):
        problems.append("limits is not the stored-prefix statement")
    if "may_claim_absent" not in doc:
        problems.append("may_claim_absent is not false")
    problems.extend(_absence_problems(doc))
    for phrase in forbidden_strings(doc):
        problems.append(f"a string value contains {phrase!r}")

    query = doc.get("query")
    kind = _query_problems(query, problems)
    grade = doc.get("grade")
    if grade not in GRADES:
        problems.append(f"grade {grade!r} is not one of {sorted(GRADES)}")
    if isinstance(query, Mapping):
        problems.extend(_query_value_problems(kind, query.get("value"), grade))

    coverage = doc.get("coverage")
    if "coverage" not in doc or not isinstance(coverage, Mapping):
        problems.append("coverage is missing")
        coverage_logs: list[Any] | None = None
        state: object = None
    else:
        coverage_logs = _coverage_problems(coverage, problems)
        state = coverage.get("state")

    hits = doc.get("hits")
    hit_rows = hits if isinstance(hits, list) else None
    if hit_rows is None:
        problems.append("hits is not a list")
    else:
        problems.extend(_hit_problems(kind, hit_rows))

    hit_count = doc.get("hit_count")
    problems.extend(
        _truncation_problems(
            kind=kind,
            hits=hit_rows,
            hit_count=hit_count,
            offset=doc.get("offset"),
            truncated=doc.get("truncated"),
            log_count=None if coverage_logs is None else len(coverage_logs),
        )
    )
    if isinstance(grade, str) and grade in GRADES and _is_int(hit_count) and hit_rows is not None:
        problems.extend(
            _grade_problems(
                kind=kind,
                grade=grade,
                hit_count=hit_count,
                state=state,
                logs=coverage_logs,
            )
        )
    return problems


def _query_problems(query: object, problems: list[str]) -> str | None:
    if not isinstance(query, Mapping):
        problems.append("query is not an object")
        return None
    problems.extend(
        f"unknown query key {key!r}" for key in sorted(map(str, query)) if key not in _QUERY_KEYS
    )
    kind = query.get("kind")
    value = query.get("value")
    if kind not in _KINDS:
        problems.append(f"query.kind {kind!r} is not one of {sorted(_KINDS)}")
        kind = None
    if not isinstance(value, str):
        problems.append("query.value is not a string")
    elif kind == "logs" and value != "":
        problems.append("logs query value is not empty")
    return kind if isinstance(kind, str) else None


def _query_value_problems(kind: str | None, value: object, grade: object) -> list[str]:
    """A query that was not refused has to carry the normalised text for its kind."""
    if kind is None or grade == "refused" or not isinstance(value, str):
        return []
    if kind in {"identity", "issuer", "subject"} and not _is_hex(value, 64):
        return ["query.value is not 64 lowercase hex digits"]
    if kind == "serial" and not _is_hex(value):
        return ["query.value is not lowercase hex"]
    if kind == "name":
        reference, _reason = normalise_host(value)
        if reference != value:
            return ["query.value is not the reference name"]
    if kind == "usage" and canonical_usage(value) is None:
        return ["query.value is not a key usage bit"]
    if kind == "eku":
        resolved = canonical_eku(value)
        if resolved is None or resolved[1] != value:
            return ["query.value is not the purpose label"]
    if kind == "filter" and canonical_filter(value) is None:
        return ["query.value is not a named filter"]
    return []


def _coverage_problems(coverage: Mapping[str, Any], problems: list[str]) -> list[Any]:
    if coverage.get("schema") != COVER_SCHEMA:
        problems.append(f"coverage.schema is {coverage.get('schema')!r}, not {COVER_SCHEMA}")
    if coverage.get("state") not in {"partial", "not-walked"}:
        problems.append(f"coverage.state {coverage.get('state')!r} is not partial or not-walked")
    if "may_claim_absent" not in coverage:
        problems.append("coverage.may_claim_absent is not false")
    logs = coverage.get("logs")
    if not isinstance(logs, list):
        problems.append("coverage.logs is not a list")
        return []
    for index, row in enumerate(logs):
        if not isinstance(row, Mapping):
            problems.append(f"coverage.logs[{index}] is not an object")
            continue
        if row.get("complete") is not False:
            problems.append(f"coverage.logs[{index}].complete is not false")
        if not isinstance(row.get("log_slug"), str) or row.get("log_slug") == "":
            problems.append(f"coverage.logs[{index}].log_slug is missing")
        if not isinstance(row.get("kind"), str) or row.get("kind") == "":
            problems.append(f"coverage.logs[{index}].kind is missing")
        stored = row.get("stored_through")
        if not _is_int(stored) or stored < 0:
            problems.append(f"coverage.logs[{index}].stored_through is not a non-negative integer")
        tree_size = row.get("tree_size")
        if tree_size is not None and (not _is_int(tree_size) or tree_size < 0):
            problems.append(
                f"coverage.logs[{index}].tree_size is not null or a non-negative integer"
            )
        if "tree_size" not in row:
            problems.append(f"coverage.logs[{index}].tree_size is missing")
    return list(logs)


def _hit_problems(kind: str | None, hits: list[Any]) -> list[str]:
    problems: list[str] = []
    keys: list[tuple[str, int]] = []
    for index, hit in enumerate(hits):
        where = f"hits[{index}]"
        if not isinstance(hit, Mapping):
            problems.append(f"{where} is not an object")
            continue
        missing = [key for key in HIT_KEYS if key not in hit]
        if missing:
            problems.append(f"{where} is missing {', '.join(missing)}")
        problems.extend(
            f"{where} has unknown key {key!r}"
            for key in sorted(map(str, hit))
            if key not in _HIT_KEY_SET
        )
        log_slug = hit.get("log_slug")
        leaf_index = hit.get("leaf_index")
        if isinstance(log_slug, str) and log_slug and _is_int(leaf_index):
            keys.append((log_slug, leaf_index))
        else:
            problems.append(f"{where} has no log_slug and leaf_index")
        if not _is_hex(hit.get("identity"), 64):
            problems.append(f"{where}.identity is not 64 lowercase hex digits")
        entry_type = hit.get("entry_type")
        if not isinstance(entry_type, str) or entry_type == "":
            problems.append(f"{where}.entry_type is missing")
        issuer = hit.get("issuer")
        if issuer is not None and not _is_hex(issuer, 64):
            problems.append(f"{where}.issuer is not null or 64 lowercase hex digits")
        if not isinstance(hit.get("issuer_authenticated"), bool):
            problems.append(f"{where}.issuer_authenticated is not a boolean")
        subject = hit.get("subject_spki_sha256")
        if subject is not None and not _is_hex(subject, 64):
            problems.append(f"{where}.subject_spki_sha256 is not null or 64 lowercase hex digits")
        serial = hit.get("serial")
        if serial is not None and not isinstance(serial, str):
            problems.append(f"{where}.serial is not null or a string")
        subject_cn = hit.get("subject_cn")
        if subject_cn is not None and not isinstance(subject_cn, str):
            problems.append(f"{where}.subject_cn is not null or a string")
        names = hit.get("names")
        if not isinstance(names, list) or not all(isinstance(item, str) for item in names):
            problems.append(f"{where}.names is not a list of strings")
        elif names != sorted(names):
            problems.append(f"{where}.names is not sorted")
        match = hit.get("match")
        if match not in {"exact", "wildcard"}:
            problems.append(f"{where}.match is not exact or wildcard")
        elif match == "wildcard" and kind != "name":
            problems.append(f"{where}.match wildcard is only for a name query")
    if keys != sorted(keys):
        problems.append("hits are not ordered by log_slug and leaf_index")
    if len(keys) != len(set(keys)):
        problems.append("hits repeat a log_slug and leaf_index")
    return problems


def _truncation_problems(
    *,
    kind: str | None,
    hits: list[Any] | None,
    hit_count: object,
    offset: object,
    truncated: object,
    log_count: int | None,
) -> list[str]:
    """The page rule, and the logs exception to it.

    For a leaf query, `hits` holds at most `HIT_CAP` rows starting at `offset`.
    `truncated` is true when a further row exists after that page. A logs answer
    has no hit rows, `offset` 0, and `truncated` false.
    """
    problems: list[str] = []
    if hits is None:
        return problems
    if not _is_int(hit_count):
        problems.append("hit_count is not an integer")
        return problems
    if isinstance(offset, bool) or not _is_int(offset) or offset < 0:
        problems.append("offset is not a non-negative integer")
        return problems
    if not isinstance(truncated, bool):
        problems.append("truncated is not a boolean")
        return problems
    if hit_count < 0:
        problems.append("hit_count is negative")
        return problems
    if kind == "logs":
        if hits:
            problems.append("logs query has hit rows")
        if truncated is not False:
            problems.append("logs query is truncated, but it does not return hit rows")
        if offset != 0:
            problems.append("logs query carries an offset")
        if log_count is not None and hit_count != log_count:
            problems.append("hit_count is not the number of coverage logs")
        return problems
    remaining = max(hit_count - offset, 0)
    expected_len = min(remaining, HIT_CAP)
    expected_flag = offset + expected_len < hit_count
    if len(hits) != expected_len or truncated is not expected_flag:
        problems.append(
            f"truncated is {truncated} with {len(hits)} hits and hit_count {hit_count}, "
            f"against a cap of {HIT_CAP} at offset {offset}"
        )
    return problems


def _grade_problems(
    *,
    kind: str | None,
    grade: str,
    hit_count: int,
    state: object,
    logs: list[Any] | None,
) -> list[str]:
    if kind == "logs":
        expected = _logs_grade(logs or [])
        if grade != expected:
            return [f"grade {grade!r} does not follow from the stored prefixes"]
        return []
    if hit_count > 0:
        if grade != "observed":
            return ["grade is not observed while hit_count is greater than zero"]
        return []
    if grade == "refused":
        return []
    expected = "not-in-stored-prefix" if state == "not-walked" else "none-seen-partial"
    if grade != expected:
        return [
            f"grade {grade!r} does not follow from an empty result and coverage state {state!r}"
        ]
    return []


def _absence_problems(value: object, path: str = "") -> list[str]:
    """Every `may_claim_absent` value in `value` must be false. Keys are the control, not the claim."""
    problems: list[str] = []
    if isinstance(value, Mapping):
        for key, item in value.items():
            here = f"{path}.{key}" if path else str(key)
            if key == "may_claim_absent":
                if item is not False:
                    problems.append(f"{here} is not false")
            else:
                problems.extend(_absence_problems(item, here))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            problems.extend(_absence_problems(item, f"{path}[{index}]"))
    return problems
