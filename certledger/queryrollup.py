"""Aggregate counts over a stored harvest prefix (`cl.query-aggregate`).

The figures are counts of leaves this process read out of preserve shards and
tiles. Coverage is the preserve cursors beside those directories. `complete`
stays false, and `may_claim_absent` stays false: a cursor is a budget, and one
directory is one path.

Issuer role comes from the issuer certificate when a chain or an `issuers/`
file actually carries it. A self-issued certificate with `cA` true is `root`.
A `cA` certificate whose issuer name differs from its subject is
`intermediate`. A precertificate signing certificate that does not assert `cA`
is `precert-signer`. Anything else, including an issuer key whose certificate
was not in the stored bytes, is `unlabelled`. The role is a label on the
stored certificate, not a trust decision.

`by_tld` groups by the last label of each DNS subject alternative name.
`www.example.co.uk` is `uk`. This is not a public-suffix list. A leaf with
two different last labels is counted in both, so the TLD rows can sum to more
than `leaves`. Subject organization and country do the same. Issuer rows do
not: each leaf has one issuer bucket.

`by_key_usage` counts each asserted key-usage bit. `by_extended_key_usage`
counts each extended key usage purpose, labelled with the short name when
`keyuse.purpose_label` has one. `subordinate_ca` is a leaf that asserts `cA`
and `keyCertSign` and is not self-issued. `code_signing` is the codeSigning
purpose. `anyExtendedKeyUsage` is not counted as code signing. A leaf can
carry several bits, so those rows can sum to more than `leaves`.

Common names are not a rollup and not a search index. DNS names are the
subject alternative names `names.names_of` already returns.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from asn1core import Asn1Error, Certificate, parse_certificate
from asn1core.extensions import parse_extended_key_usage
from ctspy import entry as ctentry
from ctspy.errors import CtspyError
from ctspy.tiles import FULL_WIDTH, TileLeaf, parse_data_tile

from .attribution import PRECERT_SIGNING_EKU
from .entries import EntryRecord, certificate_ca_flag
from .errors import CertLedgerError
from .harvestio import (
    CURSOR_SCHEMA,
    HarvestFormatError,
    iter_cle1_file,
    load_cursor,
    parse_log_id,
    preserve_receipt,
    record_from_cle1,
)
from .keyuse import purpose_label, usage_of
from .names import names_of
from .querycover import coverage_from_cursors
from .queryschema import COVER_SCHEMA, forbidden_strings
from .tileio import TILE_CURSOR_SCHEMA, TileFormatError, iter_tile_files, load_tile_cursor
from .tiles import record_from_tile_leaf

AGGREGATE_SCHEMA = "certledger.query-aggregate/1"
ROW_CAP = 200
LIMITS = ["stored prefix only", "single path"]
GRADES = frozenset({"observed", "none-seen-partial", "not-in-stored-prefix", "unbuilt"})
ROLES = ("root", "intermediate", "precert-signer", "unlabelled")
ENTRY_TYPES = ("x509", "precert", "opaque")
LOGGED_CA = ("true", "false", "unset")
COUNTING = {
    "by_issuer": "one leaf, one issuer",
    "by_tld": "one leaf in each distinct last dns label",
    "by_subject_organization": "one leaf in each distinct organization",
    "by_subject_country": "one leaf in each distinct country",
    "by_key_usage": "one leaf in each asserted key usage bit",
    "by_extended_key_usage": "one leaf in each extended key usage purpose",
    "subordinate_ca": "cA and keyCertSign, issuer name different from subject",
    "code_signing": "extended key usage lists codeSigning",
}
_ORG = "2.5.4.10"
_COUNTRY = "2.5.4.6"
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z\Z")
_SHARD = re.compile(r"shard-(\d+)\.cle1\Z")
_NOTE_CAP = 20
_DOC_KEYS = frozenset(
    {
        "schema",
        "may_claim_absent",
        "grade",
        "limits",
        "coverage",
        "leaves",
        "built_utc",
        "notes",
        "counting",
        "by_issuer",
        "by_issuer_role",
        "by_tld",
        "by_subject_organization",
        "by_subject_country",
        "by_entry_type",
        "by_logged_ca",
        "by_key_usage",
        "by_extended_key_usage",
        "subordinate_ca",
        "code_signing",
        "dns",
    }
)
_BUCKET_KEYS = frozenset({"distinct", "truncated", "counted", "omitted_leaves", "rows"})
_ISSUER_KEYS = frozenset(
    {
        "issuer_spki_sha256",
        "name",
        "role",
        "leaves",
        "authenticated_leaves",
        "chain_asserted_leaves",
    }
)

__all__ = [
    "AGGREGATE_SCHEMA",
    "COUNTING",
    "GRADES",
    "LIMITS",
    "ROW_CAP",
    "read_rollup",
    "render",
    "rollup",
    "unbuilt",
    "validate",
    "write_rollup",
]


@dataclass
class _Issuer:
    leaves: int = 0
    authenticated: int = 0
    chain_asserted: int = 0
    name: str | None = None
    role: str = "unlabelled"


@dataclass
class _Rollup:
    leaves: int = 0
    with_san: int = 0
    without_san: int = 0
    with_wildcard: int = 0
    issuers: dict[str, _Issuer] = field(default_factory=dict)
    tlds: Counter[str] = field(default_factory=Counter)
    organizations: dict[str, tuple[str, int]] = field(default_factory=dict)
    countries: Counter[str] = field(default_factory=Counter)
    entry_types: Counter[str] = field(default_factory=Counter)
    logged_ca: Counter[str] = field(default_factory=Counter)
    key_bits: Counter[str] = field(default_factory=Counter)
    purposes: Counter[str] = field(default_factory=Counter)
    subordinate_ca: int = 0
    code_signing: int = 0
    notes: list[str] = field(default_factory=list)
    withheld_names: int = 0

    def note(self, text: str) -> None:
        if text not in self.notes:
            self.notes.append(text)

    def add_leaf(
        self,
        record: EntryRecord,
        issuer_der: bytes | None,
        *,
        authenticated: bool,
    ) -> None:
        self.leaves += 1
        self.entry_types[record.entry_type if record.entry_type in ENTRY_TYPES else "opaque"] += 1
        if record.ca is True:
            self.logged_ca["true"] += 1
        elif record.ca is False:
            self.logged_ca["false"] += 1
        else:
            self.logged_ca["unset"] += 1
        parsed = record.signed_certificate()
        names = names_of(parsed).dns
        if names:
            self.with_san += 1
        else:
            self.without_san += 1
        if any(name.startswith("*.") for name in names):
            self.with_wildcard += 1
        seen_tld: set[str] = set()
        for name in names:
            label = _tld(name)
            if label and label not in seen_tld:
                seen_tld.add(label)
                self.tlds[label] += 1
        if parsed is not None:
            seen_org: set[str] = set()
            for organization in parsed.subject.values(_ORG):
                key = organization.casefold()
                if not key or key in seen_org:
                    continue
                seen_org.add(key)
                current = self.organizations.get(key)
                if current is None:
                    self.organizations[key] = (organization, 1)
                else:
                    self.organizations[key] = (current[0], current[1] + 1)
            for country in parsed.subject.values(_COUNTRY):
                folded = country.strip().upper()
                if folded:
                    self.countries[folded] += 1
        usage = usage_of(parsed, ca=record.ca)
        for bit in usage.key_usage:
            self.key_bits[bit] += 1
        for oid in usage.extended_key_usage:
            self.purposes[oid] += 1
        if usage.subordinate_ca:
            self.subordinate_ca += 1
        if usage.code_signing:
            self.code_signing += 1
        key = record.issuer.hex() if record.issuer is not None and len(record.issuer) == 32 else ""
        if key == "" and issuer_der is not None:
            derived = _spki(issuer_der)
            if derived is not None:
                key = derived
                authenticated = False
        row = self.issuers.setdefault(key, _Issuer())
        row.leaves += 1
        if key and authenticated:
            row.authenticated += 1
        elif key:
            row.chain_asserted += 1
        if issuer_der is not None and key:
            _remember_issuer(self, row, issuer_der)


def rollup(
    slug_dirs: Sequence[Path],
    *,
    limit: int | None = None,
    progress: Callable[[int], None] | None = None,
) -> dict[str, Any]:
    """Count the stored prefix of `slug_dirs`.

    `limit` caps leaves per directory. A torn shard tail is noted and the
    leaves framed before it are kept. The returned document has already passed
    `validate`.
    """
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
        raise ValueError("limit must be a non-negative integer")
    directories = [Path(path) for path in slug_dirs]
    coverage = _force_coverage(coverage_from_cursors(directories))
    state = _Rollup()
    for directory in directories:
        _read_directory(directory, state, limit, progress)
    if progress is not None and state.leaves and state.leaves % 10000 != 0:
        progress(state.leaves)
    document = _document(state, coverage)
    problems = validate(document)
    if problems:
        raise CertLedgerError(f"rollup document: {problems[0]}")
    return document


def unbuilt(coverage: Mapping[str, Any]) -> dict[str, Any]:
    """A document for a reader that has no rollup file yet.

    The coverage is the reader's live cursors. `leaves` is 0 because this
    function did not read shards. The grade is `unbuilt`.
    """
    state = _Rollup()
    state.note("query_rollup has not written this document")
    return _document(state, _force_coverage(coverage), grade="unbuilt", built_utc=None)


def render(document: Mapping[str, Any]) -> bytes:
    """ASCII JSON, sorted keys, trailing newline."""
    return (json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode(
        "ascii"
    )


def write_rollup(path: Path, document: Mapping[str, Any]) -> None:
    """Write `document` to `path` by replacing a sibling temporary file."""
    problems = validate(document)
    if problems:
        raise CertLedgerError(f"rollup document: {problems[0]}")
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.building")
    temporary.write_bytes(render(document))
    temporary.replace(path)


def read_rollup(path: Path) -> dict[str, Any]:
    """The rollup file at `path`. A missing, unreadable, or invalid file is an error."""
    try:
        text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise CertLedgerError(f"no rollup file at {path}") from exc
    try:
        payload = json.loads(text)
    except (json.JSONDecodeError, UnicodeError) as exc:
        raise CertLedgerError(f"{path} is not a rollup document") from exc
    problems = validate(payload)
    if problems:
        raise CertLedgerError(f"{path}: {problems[0]}")
    if not isinstance(payload, dict):
        raise CertLedgerError(f"{path} is not a rollup document")
    return payload


def validate(document: Any) -> list[str]:
    """Problems in a rollup document. An empty list means the document is acceptable."""
    if not isinstance(document, Mapping):
        return ["document is not an object"]
    problems: list[str] = []
    problems.extend(
        f"unknown document key {key!r}"
        for key in sorted(map(str, document))
        if key not in _DOC_KEYS
    )
    if document.get("schema") != AGGREGATE_SCHEMA:
        problems.append(f"schema is {document.get('schema')!r}, not {AGGREGATE_SCHEMA}")
    if document.get("may_claim_absent") is not False:
        problems.append("may_claim_absent is not false")
    if document.get("limits") != LIMITS:
        problems.append("limits is not the stored-prefix statement")
    if document.get("counting") != COUNTING:
        problems.append("counting is not the stored statement")
    grade = document.get("grade")
    if grade not in GRADES:
        problems.append(f"grade {grade!r} is not one of {sorted(GRADES)}")
    leaves = document.get("leaves")
    if isinstance(leaves, bool) or not isinstance(leaves, int) or leaves < 0:
        problems.append("leaves is not a non-negative integer")
        leaves = None
    built = document.get("built_utc")
    if built is not None and not (isinstance(built, str) and _STAMP.fullmatch(built)):
        problems.append("built_utc is not a UTC stamp or null")
    if grade == "unbuilt" and built is not None:
        problems.append("an unbuilt document has no built_utc")
    if grade == "unbuilt" and leaves not in (None, 0):
        problems.append("an unbuilt document has no leaves")
    if grade == "observed" and isinstance(leaves, int) and leaves < 1:
        problems.append("observed requires leaves")
    notes = document.get("notes")
    if not isinstance(notes, list) or any(not isinstance(item, str) for item in notes):
        problems.append("notes is not a list of strings")
    problems.extend(forbidden_strings(document))
    coverage = document.get("coverage")
    state = _coverage_state(coverage, problems)
    if (
        isinstance(grade, str)
        and isinstance(leaves, int)
        and grade != "unbuilt"
        and state is not None
    ):
        expected = _grade(leaves, state)
        if grade != expected:
            problems.append(f"grade {grade!r} does not follow the leaf count and coverage")
    problems.extend(_bucket_problems(document.get("by_issuer"), "issuer_spki_sha256", issuer=True))
    problems.extend(_role_problems(document.get("by_issuer_role")))
    problems.extend(_bucket_problems(document.get("by_tld"), "tld"))
    problems.extend(_bucket_problems(document.get("by_subject_organization"), "organization"))
    problems.extend(_bucket_problems(document.get("by_subject_country"), "country"))
    problems.extend(_fixed_problems(document.get("by_entry_type"), "entry_type", ENTRY_TYPES))
    problems.extend(_fixed_problems(document.get("by_logged_ca"), "ca", LOGGED_CA))
    problems.extend(_bucket_problems(document.get("by_key_usage"), "bit"))
    problems.extend(_bucket_problems(document.get("by_extended_key_usage"), "purpose"))
    problems.extend(_dns_problems(document.get("dns"), leaves))
    problems.extend(_count_field(document.get("subordinate_ca"), "subordinate_ca", leaves))
    problems.extend(_count_field(document.get("code_signing"), "code_signing", leaves))
    if isinstance(leaves, int):
        problems.extend(_sum_problems(document.get("by_issuer"), leaves, exact=True))
        problems.extend(_sum_problems(document.get("by_entry_type"), leaves, exact=True))
        problems.extend(_sum_problems(document.get("by_logged_ca"), leaves, exact=True))
    return problems


def _read_directory(
    directory: Path,
    state: _Rollup,
    limit: int | None,
    progress: Callable[[int], None] | None,
) -> None:
    schema = _schema(directory)
    if schema == CURSOR_SCHEMA:
        _read_entries(directory, state, limit, progress)
        return
    if schema == TILE_CURSOR_SCHEMA:
        _read_tiles(directory, state, limit, progress)
        return
    state.note(f"{directory.name}: cursor is not a preserve shard or tile cursor")


def _read_entries(
    directory: Path,
    state: _Rollup,
    limit: int | None,
    progress: Callable[[int], None] | None,
) -> None:
    try:
        cursor = load_cursor(directory)
        log_id = parse_log_id(cursor.get("log_id"))
    except (HarvestFormatError, OSError, ValueError):
        state.note(f"{directory.name}: entries cursor could not be read")
        return
    origin_value = cursor.get("origin")
    origin = origin_value if isinstance(origin_value, str) else ""
    started_value = cursor.get("started_utc")
    started = started_value if isinstance(started_value, str) else None
    receipt = preserve_receipt(origin, started_utc=started)
    seen = 0
    for path in _shard_paths(directory):
        if limit is not None and seen >= limit:
            break
        try:
            for index, leaf, extra in iter_cle1_file(path):
                if limit is not None and seen >= limit:
                    break
                record = record_from_cle1(index, leaf, extra, log_id=log_id, receipt=receipt)
                der = _chain_issuer(record.issuer, _chain(leaf, extra))
                state.add_leaf(record, der, authenticated=record.issuer_authenticated)
                seen += 1
                if progress is not None and state.leaves % 10000 == 0:
                    progress(state.leaves)
        except HarvestFormatError:
            state.note(f"{directory.name}: a shard tail did not frame")
    if limit is not None and seen >= limit:
        state.note(f"{directory.name}: count stopped at {limit} leaves")


def _read_tiles(
    directory: Path,
    state: _Rollup,
    limit: int | None,
    progress: Callable[[int], None] | None,
) -> None:
    try:
        cursor = load_tile_cursor(directory)
        log_id = parse_log_id(cursor.get("log_id"))
    except (TileFormatError, HarvestFormatError, OSError, ValueError):
        state.note(f"{directory.name}: tile cursor could not be read")
        return
    monitoring = cursor.get("monitoring_url")
    origin = monitoring if isinstance(monitoring, str) else ""
    if not origin and isinstance(cursor.get("origin"), str):
        origin = cursor["origin"]
    started = cursor.get("started_utc") if isinstance(cursor.get("started_utc"), str) else None
    receipt = preserve_receipt(origin, started_utc=started)
    try:
        paths = list(iter_tile_files(directory))
    except FileNotFoundError:
        state.note(f"{directory.name}: no tile directory")
        return
    seen = 0
    for path in paths:
        if limit is not None and seen >= limit:
            break
        try:
            leaves = parse_data_tile(path.read_bytes())
        except (CtspyError, OSError):
            state.note(f"{directory.name}: a tile did not parse")
            continue
        tile_index = int(path.name[10:18])
        for position, tile_leaf in enumerate(leaves):
            if limit is not None and seen >= limit:
                break
            record = record_from_tile_leaf(
                tile_leaf,
                log_id=log_id,
                index=tile_index * FULL_WIDTH + position,
                receipt=receipt,
            )
            der = _fingerprint_issuer(directory, tile_leaf)
            state.add_leaf(record, der, authenticated=record.issuer_authenticated)
            seen += 1
            if progress is not None and state.leaves % 10000 == 0:
                progress(state.leaves)
    if limit is not None and seen >= limit:
        state.note(f"{directory.name}: count stopped at {limit} leaves")


_UNSET = object()


def _document(
    state: _Rollup,
    coverage: dict[str, Any],
    *,
    grade: str | None = None,
    built_utc: str | None | object = _UNSET,
) -> dict[str, Any]:
    if grade is None:
        grade = _grade(state.leaves, str(coverage.get("state")))
    stamp: str | None
    if built_utc is _UNSET:
        stamp = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    elif isinstance(built_utc, str) or built_utc is None:
        stamp = built_utc
    else:
        stamp = None
    notes = list(state.notes[:_NOTE_CAP])
    extra = len(state.notes) - len(notes)
    if extra > 0:
        notes.append(f"{extra} further notes omitted")
    if state.withheld_names:
        notes.append("one or more issuer names were withheld")
    return {
        "schema": AGGREGATE_SCHEMA,
        "may_claim_absent": False,
        "grade": grade,
        "limits": list(LIMITS),
        "coverage": coverage,
        "leaves": state.leaves,
        "built_utc": stamp,
        "notes": notes,
        "counting": dict(COUNTING),
        "by_issuer": _issuer_bucket(state),
        "by_issuer_role": _role_rows(state),
        "by_tld": _counter_bucket(state.tlds, "tld"),
        "by_subject_organization": _org_bucket(state),
        "by_subject_country": _counter_bucket(state.countries, "country"),
        "by_entry_type": {
            "rows": [
                {"entry_type": name, "leaves": state.entry_types[name]} for name in ENTRY_TYPES
            ]
        },
        "by_logged_ca": {
            "rows": [{"ca": name, "leaves": state.logged_ca[name]} for name in LOGGED_CA]
        },
        "by_key_usage": _counter_bucket(state.key_bits, "bit"),
        "by_extended_key_usage": _purpose_bucket(state),
        "subordinate_ca": state.subordinate_ca,
        "code_signing": state.code_signing,
        "dns": {
            "leaves_with_san": state.with_san,
            "leaves_without_san": state.without_san,
            "leaves_with_wildcard": state.with_wildcard,
        },
    }


def _purpose_bucket(state: _Rollup) -> dict[str, Any]:
    ranked = sorted(
        ((purpose_label(oid), count) for oid, count in state.purposes.items()),
        key=lambda item: (-item[1], item[0]),
    )
    rows: list[dict[str, Any]] = [{"purpose": label, "leaves": count} for label, count in ranked]
    return _cap(rows)


def _issuer_bucket(state: _Rollup) -> dict[str, Any]:
    rows = [_issuer_row(key, row) for key, row in state.issuers.items()]
    rows.sort(key=lambda item: (-int(item["leaves"]), item["issuer_spki_sha256"] or ""))
    return _cap(rows)


def _issuer_row(key: str, row: _Issuer) -> dict[str, Any]:
    return {
        "issuer_spki_sha256": key or None,
        "name": row.name,
        "role": row.role,
        "leaves": row.leaves,
        "authenticated_leaves": row.authenticated,
        "chain_asserted_leaves": row.chain_asserted,
    }


def _role_rows(state: _Rollup) -> dict[str, Any]:
    leaves: Counter[str] = Counter()
    issuers: Counter[str] = Counter()
    for row in state.issuers.values():
        role = row.role if row.role in ROLES else "unlabelled"
        leaves[role] += row.leaves
        issuers[role] += 1
    return {
        "rows": [{"role": role, "issuers": issuers[role], "leaves": leaves[role]} for role in ROLES]
    }


def _org_bucket(state: _Rollup) -> dict[str, Any]:
    ranked = sorted(state.organizations.values(), key=lambda item: (-item[1], item[0]))
    rows = [{"organization": label, "leaves": count} for label, count in ranked]
    return _cap(rows)


def _counter_bucket(counter: Counter[str], label: str) -> dict[str, Any]:
    ranked = sorted(counter.items(), key=lambda item: (-item[1], item[0]))
    rows = [{label: key, "leaves": count} for key, count in ranked]
    return _cap(rows)


def _cap(rows: list[dict[str, Any]]) -> dict[str, Any]:
    counted = sum(int(row["leaves"]) for row in rows)
    shown = rows[:ROW_CAP]
    omitted = counted - sum(int(row["leaves"]) for row in shown)
    return {
        "distinct": len(rows),
        "truncated": len(rows) > ROW_CAP,
        "counted": counted,
        "omitted_leaves": omitted,
        "rows": shown,
    }


def _remember_issuer(state: _Rollup, row: _Issuer, der: bytes) -> None:
    parsed = _read(der)
    if parsed is None:
        return
    role = _role(der, parsed)
    if row.role == "unlabelled":
        row.role = role
    elif role != "unlabelled" and role != row.role:
        state.note("one issuer key was seen with two roles")
    if row.name is not None:
        return
    text = parsed.subject.rfc4514()
    if forbidden_strings(text):
        state.withheld_names += 1
        return
    row.name = text


def _role(der: bytes, parsed: Certificate) -> str:
    ca = certificate_ca_flag(der) is True
    if ca and parsed.issuer == parsed.subject:
        return "root"
    if ca:
        return "intermediate"
    if _psc(parsed):
        return "precert-signer"
    return "unlabelled"


def _psc(parsed: Certificate) -> bool:
    extension = parsed.extension("2.5.29.37")
    if extension is None:
        return False
    try:
        return PRECERT_SIGNING_EKU in parse_extended_key_usage(extension.value)
    except Asn1Error:
        return False


def _chain_issuer(issuer: bytes | None, chain: tuple[bytes, ...]) -> bytes | None:
    if not chain:
        return None
    if issuer is None or len(issuer) != 32:
        return chain[0]
    for der in chain:
        if _spki(der) == issuer.hex():
            return der
    return None


def _fingerprint_issuer(directory: Path, leaf: TileLeaf) -> bytes | None:
    if not leaf.chain:
        return None
    fingerprint = leaf.chain[0]
    path = directory / "issuers" / f"{fingerprint.hex()}.der"
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if hashlib.sha256(data).digest() != fingerprint:
        return None
    return data


def _chain(leaf: bytes, extra: bytes) -> tuple[bytes, ...]:
    try:
        parsed = ctentry.MerkleTreeLeaf.parse(leaf)
        stored = ctentry.parse_extra_data(parsed, extra)
    except CtspyError:
        return ()
    chain = getattr(stored, "chain", None)
    if not isinstance(chain, tuple):
        return ()
    return tuple(item for item in chain if isinstance(item, bytes))


def _spki(der: bytes) -> str | None:
    parsed = _read(der)
    if parsed is None:
        return None
    return hashlib.sha256(parsed.subject_public_key_info).hexdigest()


def _read(der: bytes) -> Certificate | None:
    for strict, lenient in ((True, False), (True, True), (False, False)):
        try:
            return parse_certificate(der, der=strict, lenient_values=lenient)
        except Asn1Error:
            continue
    return None


def _tld(name: str) -> str:
    host = name[2:] if name.startswith("*.") else name
    host = host.strip(".").lower()
    if not host:
        return ""
    return host.rsplit(".", 1)[-1]


def _grade(leaves: int, state: str) -> str:
    if leaves > 0:
        return "observed"
    if state == "not-walked":
        return "not-in-stored-prefix"
    return "none-seen-partial"


def _force_coverage(coverage: Mapping[str, Any]) -> dict[str, Any]:
    logs: list[dict[str, Any]] = []
    raw_logs = coverage.get("logs")
    if isinstance(raw_logs, list):
        for item in raw_logs:
            if isinstance(item, Mapping):
                row = dict(item)
                row["complete"] = False
                logs.append(row)
    state = coverage.get("state")
    if state not in {"partial", "not-walked"}:
        state = "not-walked"
    return {
        "schema": COVER_SCHEMA,
        "state": state,
        "may_claim_absent": False,
        "logs": logs,
    }


def _schema(directory: Path) -> str | None:
    path = directory / "cursor.json"
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError):
        return None
    if isinstance(payload, dict):
        schema = payload.get("schema")
        if isinstance(schema, str):
            return schema
    return None


def _shard_paths(directory: Path) -> list[Path]:
    ranked: list[tuple[int, str, Path]] = []
    for path in directory.glob("shard-*.cle1"):
        if not path.is_file():
            continue
        match = _SHARD.fullmatch(path.name)
        if match is None:
            continue
        ranked.append((int(match.group(1)), path.name, path))
    ranked.sort()
    return [path for _, _, path in ranked]


def _coverage_state(coverage: object, problems: list[str]) -> str | None:
    if not isinstance(coverage, Mapping):
        problems.append("coverage is missing")
        return None
    if coverage.get("schema") != COVER_SCHEMA:
        problems.append("coverage schema is wrong")
    if coverage.get("may_claim_absent") is not False:
        problems.append("coverage may_claim_absent is not false")
    state = coverage.get("state")
    if state not in {"partial", "not-walked"}:
        problems.append("coverage state is wrong")
        state = None
    logs = coverage.get("logs")
    if not isinstance(logs, list):
        problems.append("coverage logs is not a list")
        return state if isinstance(state, str) else None
    for index, row in enumerate(logs):
        if not isinstance(row, Mapping):
            problems.append(f"coverage log {index} is not an object")
            continue
        if row.get("complete") is not False:
            problems.append(f"coverage log {index} complete is not false")
    return state if isinstance(state, str) else None


def _bucket_problems(bucket: object, label: str, *, issuer: bool = False) -> list[str]:
    if not isinstance(bucket, Mapping):
        return [f"{label} bucket is missing"]
    problems: list[str] = []
    problems.extend(
        f"unknown {label} key {key!r}"
        for key in sorted(map(str, bucket))
        if key not in _BUCKET_KEYS
    )
    rows = bucket.get("rows")
    distinct = bucket.get("distinct")
    truncated = bucket.get("truncated")
    counted = bucket.get("counted")
    omitted = bucket.get("omitted_leaves")
    if not isinstance(rows, list):
        return [*problems, f"{label} rows is not a list"]
    if isinstance(distinct, bool) or not isinstance(distinct, int) or distinct < 0:
        problems.append(f"{label} distinct is not a count")
        distinct = None
    if not isinstance(truncated, bool):
        problems.append(f"{label} truncated is not a boolean")
    if isinstance(counted, bool) or not isinstance(counted, int) or counted < 0:
        problems.append(f"{label} counted is not a count")
        counted = None
    if isinstance(omitted, bool) or not isinstance(omitted, int) or omitted < 0:
        problems.append(f"{label} omitted_leaves is not a count")
        omitted = None
    if len(rows) > ROW_CAP:
        problems.append(f"{label} has more than {ROW_CAP} rows")
    shown = 0
    previous: tuple[int, str] | None = None
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            problems.append(f"{label} row {index} is not an object")
            continue
        if issuer:
            problems.extend(_issuer_row_problems(row, index))
            marker = row.get("issuer_spki_sha256")
            marker_text = "" if marker is None else str(marker)
        else:
            if set(map(str, row)) != {label, "leaves"}:
                problems.append(f"{label} row {index} keys are wrong")
            value = row.get(label)
            if not isinstance(value, str) or value == "":
                problems.append(f"{label} row {index} label is empty")
            marker_text = value if isinstance(value, str) else ""
        leaves = row.get("leaves")
        if isinstance(leaves, bool) or not isinstance(leaves, int) or leaves < 0:
            problems.append(f"{label} row {index} leaves is not a count")
            leaves = 0
        shown += leaves
        order = (-leaves, marker_text)
        if previous is not None and order < previous:
            problems.append(f"{label} rows are not ordered by count")
        previous = order
    if isinstance(distinct, int) and isinstance(truncated, bool):
        if truncated != (distinct > len(rows)):
            problems.append(f"{label} truncated does not match distinct")
        if not truncated and distinct != len(rows):
            problems.append(f"{label} distinct does not match its rows")
    if isinstance(counted, int) and isinstance(omitted, int) and counted != shown + omitted:
        problems.append(f"{label} counted does not match its rows")
    return problems


def _issuer_row_problems(row: Mapping[str, Any], index: int) -> list[str]:
    problems = [
        f"unknown issuer key {key!r}" for key in sorted(map(str, row)) if key not in _ISSUER_KEYS
    ]
    spki = row.get("issuer_spki_sha256")
    if spki is not None and not (isinstance(spki, str) and len(spki) == 64 and _hex(spki)):
        problems.append(f"issuer row {index} spki is not 32 bytes of hex")
    name = row.get("name")
    if name is not None and not isinstance(name, str):
        problems.append(f"issuer row {index} name is not text")
    if row.get("role") not in ROLES:
        problems.append(f"issuer row {index} role is unknown")
    leaves = row.get("leaves")
    authenticated = row.get("authenticated_leaves")
    asserted = row.get("chain_asserted_leaves")
    if (
        spki is not None
        and isinstance(leaves, int)
        and not isinstance(leaves, bool)
        and isinstance(authenticated, int)
        and not isinstance(authenticated, bool)
        and isinstance(asserted, int)
        and not isinstance(asserted, bool)
        and authenticated + asserted != leaves
    ):
        problems.append(f"issuer row {index} proof counts do not add up")
    if spki is None and (authenticated not in (0, None) or asserted not in (0, None)):
        problems.append(f"issuer row {index} has a proof count and no issuer")
    return problems


def _role_problems(bucket: object) -> list[str]:
    if not isinstance(bucket, Mapping) or set(map(str, bucket)) != {"rows"}:
        return ["by_issuer_role is missing"]
    rows = bucket.get("rows")
    if not isinstance(rows, list):
        return ["by_issuer_role rows is not a list"]
    problems: list[str] = []
    seen: list[str] = []
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping):
            problems.append(f"role row {index} is not an object")
            continue
        if set(map(str, row)) != {"role", "issuers", "leaves"}:
            problems.append(f"role row {index} keys are wrong")
        role = row.get("role")
        if not isinstance(role, str):
            problems.append(f"role row {index} role is missing")
        else:
            seen.append(role)
        for key in ("issuers", "leaves"):
            value = row.get(key)
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                problems.append(f"role row {index} {key} is not a count")
    if seen != list(ROLES):
        problems.append("by_issuer_role does not list every role")
    return problems


def _fixed_problems(bucket: object, label: str, expected: tuple[str, ...]) -> list[str]:
    if not isinstance(bucket, Mapping) or set(map(str, bucket)) != {"rows"}:
        return [f"{label} is missing"]
    rows = bucket.get("rows")
    if not isinstance(rows, list):
        return [f"{label} rows is not a list"]
    problems: list[str] = []
    seen: list[str] = []
    for index, row in enumerate(rows):
        if not isinstance(row, Mapping) or set(map(str, row)) != {label, "leaves"}:
            problems.append(f"{label} row {index} keys are wrong")
            continue
        value = row.get(label)
        if isinstance(value, str):
            seen.append(value)
        leaves = row.get("leaves")
        if isinstance(leaves, bool) or not isinstance(leaves, int) or leaves < 0:
            problems.append(f"{label} row {index} leaves is not a count")
    if seen != list(expected):
        problems.append(f"{label} does not list every value")
    return problems


def _count_field(value: object, name: str, leaves: int | None) -> list[str]:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return [f"{name} is not a count"]
    if leaves is not None and value > leaves:
        return [f"{name} exceeds leaves"]
    return []


def _dns_problems(dns: object, leaves: int | None) -> list[str]:
    if not isinstance(dns, Mapping):
        return ["dns is missing"]
    problems: list[str] = []
    allowed = {"leaves_with_san", "leaves_without_san", "leaves_with_wildcard"}
    problems.extend(
        f"unknown dns key {key!r}" for key in sorted(map(str, dns)) if key not in allowed
    )
    values: dict[str, int] = {}
    for key in sorted(allowed):
        value = dns.get(key)
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            problems.append(f"dns {key} is not a count")
        else:
            values[key] = value
    if (
        leaves is not None
        and "leaves_with_san" in values
        and "leaves_without_san" in values
        and values["leaves_with_san"] + values["leaves_without_san"] != leaves
    ):
        problems.append("dns san counts do not add up to leaves")
    if (
        "leaves_with_wildcard" in values
        and "leaves_with_san" in values
        and values["leaves_with_wildcard"] > values["leaves_with_san"]
    ):
        problems.append("wildcard leaves exceed leaves with a san")
    return problems


def _sum_problems(bucket: object, leaves: int, *, exact: bool) -> list[str]:
    if not isinstance(bucket, Mapping):
        return []
    rows = bucket.get("rows")
    omitted = bucket.get("omitted_leaves", 0)
    if not isinstance(rows, list) or isinstance(omitted, bool) or not isinstance(omitted, int):
        return []
    shown = 0
    for row in rows:
        if (
            isinstance(row, Mapping)
            and isinstance(row.get("leaves"), int)
            and not isinstance(row.get("leaves"), bool)
        ):
            shown += int(row["leaves"])
    if exact and "omitted_leaves" not in bucket and shown != leaves:
        return ["a fixed count does not add up to leaves"]
    if exact and "omitted_leaves" in bucket and shown + omitted != leaves:
        return ["issuer leaves do not add up"]
    return []


def _hex(value: str) -> bool:
    return all(character in "0123456789abcdef" for character in value)
