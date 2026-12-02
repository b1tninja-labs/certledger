"""One stored leaf, shown from the certificate the log already held.

`GET /leaf/<slug>/<index>` on the loopback reader calls `view_leaf`. The fields
are the signed certificate: subject and issuer in RFC 4514 form, validity,
serial, DNS subject alternative names, key usage, and extended key usage.
A precertificate contributes the TBS fields the log signed. Nothing here
re-encodes a certificate, fetches, or decides that a name is absent from a log.
"""

from __future__ import annotations

import datetime
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from .harvestio import (
    HarvestFormatError,
    iter_entry_store,
    load_cursor,
    parse_log_id,
    preserve_receipt,
    record_from_cle1,
)
from .keyuse import purpose_label, usage_of
from .names import names_of
from .queryschema import COVER_SCHEMA
from .tileio import TileFormatError, iter_tile_files, load_tile_cursor
from .tiles import record_from_tile_leaf

LEAF_SCHEMA = "certledger.leaf-view/1"
LIMITS: tuple[str, ...] = ("stored prefix only", "single path")
GRADES = frozenset({"observed", "none-seen-partial", "not-in-stored-prefix", "refused"})
_SLUG = re.compile(r"[a-z0-9][a-z0-9-]{0,63}\Z")
_SHARD = re.compile(r"shard-(\d+)\.cle1\Z")

__all__ = ["GRADES", "LEAF_SCHEMA", "LIMITS", "certificate_bytes", "validate", "view_leaf"]


def view_leaf(
    entries: Path | None,
    slug: str,
    leaf_index: int,
    coverage: Mapping[str, Any],
) -> dict[str, Any]:
    """The stored leaf at `entries / slug`, or a graded miss when it is not there.

    `slug` is a single preserve directory name. `leaf_index` is the log index.
    A tile leaf's index is `tile_index * 256 + position`. The grade is derived.
    `may_claim_absent` is false on every document this function returns.
    """
    embedded = _embed_coverage(coverage)
    if not isinstance(slug, str) or _SLUG.fullmatch(slug) is None:
        return _document(
            slug if isinstance(slug, str) else "",
            leaf_index,
            embedded,
            "refused",
            ["the log slug is not a preserve directory name"],
        )
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or leaf_index < 0:
        return _document(
            slug, 0, embedded, "refused", ["the leaf index is not a non-negative integer"]
        )
    if entries is None:
        return _document(
            slug,
            leaf_index,
            embedded,
            "refused",
            ["the entries directory was not passed to the reader"],
        )
    slug_dir = entries / slug
    if slug_dir.parent != entries:
        return _document(
            slug, leaf_index, embedded, "refused", ["the log slug is not a preserve directory name"]
        )
    record, notes = _load(slug_dir, leaf_index)
    if record is None:
        grade = (
            "not-in-stored-prefix" if embedded.get("state") == "not-walked" else "none-seen-partial"
        )
        return _document(slug, leaf_index, embedded, grade, notes)
    return _filled(slug, leaf_index, embedded, record, notes)


def certificate_bytes(entries: Path | None, slug: str, leaf_index: int) -> bytes | None:
    """The certificate bytes stored for this leaf, or None when the leaf is not there.

    An x509 entry returns the certificate the log held. A precertificate entry
    returns the precertificate stored beside the leaf. The bytes are not re-encoded.
    """
    if entries is None or not isinstance(slug, str) or _SLUG.fullmatch(slug) is None:
        return None
    if isinstance(leaf_index, bool) or not isinstance(leaf_index, int) or leaf_index < 0:
        return None
    slug_dir = entries / slug
    if slug_dir.parent != entries:
        return None
    record, _notes = _load(slug_dir, leaf_index)
    raw = getattr(record, "certificate", None)
    if isinstance(raw, bytes) and raw:
        return raw
    return None


def validate(document: Mapping[str, Any]) -> list[str]:
    """Problems in a leaf-view document. An empty list is a document this module accepts."""
    problems: list[str] = []
    if document.get("schema") != LEAF_SCHEMA:
        problems.append("schema is not the leaf view")
    if document.get("may_claim_absent") is not False:
        problems.append("may_claim_absent is not false")
    if document.get("limits") != list(LIMITS):
        problems.append("limits are not the stored pair")
    grade = document.get("grade")
    if grade not in GRADES:
        problems.append("grade is not a leaf-view grade")
    index = document.get("leaf_index")
    if isinstance(index, bool) or not isinstance(index, int) or index < 0:
        problems.append("leaf_index is not a count")
    notes = document.get("notes")
    if not isinstance(notes, list) or any(not isinstance(item, str) for item in notes):
        problems.append("notes is not a list of strings")
    coverage = document.get("coverage")
    if not isinstance(coverage, Mapping) or coverage.get("may_claim_absent") is not False:
        problems.append("coverage does not keep may_claim_absent false")
    elif isinstance(coverage.get("logs"), list):
        for row in coverage["logs"]:
            if isinstance(row, Mapping) and row.get("complete") is not False:
                problems.append("a coverage log is marked complete")
    if grade == "observed":
        identity = document.get("identity")
        if not isinstance(identity, str) or len(identity) != 64:
            problems.append("an observed leaf has no identity")
        if not isinstance(document.get("entry_type"), str):
            problems.append("an observed leaf has no entry type")
    elif document.get("entry_type") is not None or document.get("identity") is not None:
        problems.append("a miss carries leaf fields")
    if not isinstance(document.get("subordinate_ca"), bool) or not isinstance(
        document.get("code_signing"), bool
    ):
        problems.append("the usage flags are not booleans")
    for key in ("key_usage", "extended_key_usage", "dns_names", "issuer_cn", "subject_cn"):
        value = document.get(key)
        if not isinstance(value, list) or any(not isinstance(item, str) for item in value):
            problems.append(f"{key} is not a list of strings")
    return problems


def _load(slug_dir: Path, leaf_index: int) -> tuple[Any, list[str]]:
    notes: list[str] = []
    if not slug_dir.is_dir():
        return None, notes
    if any(path.is_file() and _SHARD.fullmatch(path.name) for path in slug_dir.iterdir()):
        return _from_shards(slug_dir, leaf_index, notes), notes
    if (slug_dir / "tiles").is_dir():
        return _from_tiles(slug_dir, leaf_index, notes), notes
    return None, notes


def _from_shards(slug_dir: Path, leaf_index: int, notes: list[str]) -> Any:
    try:
        cursor = load_cursor(slug_dir)
        log_id = parse_log_id(cursor.get("log_id"))
    except (HarvestFormatError, OSError) as exc:
        notes.append(str(exc))
        return None
    origin = cursor.get("origin")
    started = cursor.get("started_utc")
    receipt = preserve_receipt(
        origin if isinstance(origin, str) else "",
        started_utc=started if isinstance(started, str) else None,
    )
    try:
        for index, leaf, extra in iter_entry_store(slug_dir):
            if index == leaf_index:
                return record_from_cle1(index, leaf, extra, log_id=log_id, receipt=receipt)
            if isinstance(index, int) and index > leaf_index:
                return None
    except HarvestFormatError:
        notes.append("a shard tail did not frame")
    return None


def _from_tiles(slug_dir: Path, leaf_index: int, notes: list[str]) -> Any:
    from ctspy.tiles import FULL_WIDTH, parse_data_tile
    from ctspy.transcript import TranscriptError

    try:
        cursor = load_tile_cursor(slug_dir)
        log_id = parse_log_id(cursor.get("log_id"))
    except (TileFormatError, HarvestFormatError, OSError) as exc:
        notes.append(str(exc))
        return None
    origin = cursor.get("origin")
    started = cursor.get("started_utc")
    receipt = preserve_receipt(
        origin if isinstance(origin, str) else "",
        started_utc=started if isinstance(started, str) else None,
    )
    tile_index, position = divmod(leaf_index, FULL_WIDTH)
    for path in iter_tile_files(slug_dir):
        match = re.fullmatch(r"tile-data-(\d{8})(?:\.p[1-9]\d*)?\.bin", path.name)
        if match is None or int(match.group(1)) != tile_index:
            if match is not None and int(match.group(1)) > tile_index:
                break
            continue
        try:
            leaves = parse_data_tile(path.read_bytes())
        except (OSError, ValueError, TranscriptError) as exc:
            notes.append(str(exc))
            return None
        if position < len(leaves):
            return record_from_tile_leaf(
                leaves[position], log_id=log_id, index=leaf_index, receipt=receipt
            )
    return None


def _filled(
    slug: str,
    leaf_index: int,
    coverage: dict[str, Any],
    record: Any,
    notes: list[str],
) -> dict[str, Any]:
    parsed = record.signed_certificate()
    names = names_of(parsed)
    usage = usage_of(parsed, ca=record.ca)
    serial = None
    subject = None
    issuer = None
    not_before = None
    not_after = None
    issuer_cn: list[str] = []
    if parsed is not None:
        if isinstance(parsed.serial, int) and parsed.serial >= 0:
            serial = format(parsed.serial, "x")
        subject = parsed.subject.rfc4514()
        issuer = parsed.issuer.rfc4514()
        issuer_cn = list(parsed.issuer.values("2.5.4.3"))
        not_before = _stamp(parsed.validity.not_before)
        not_after = _stamp(parsed.validity.not_after)
    elif record.entry_type == "opaque":
        notes.append("the stored leaf did not parse as a certificate")
    document = _document(slug, leaf_index, coverage, "observed", notes)
    document.update(
        entry_type=record.entry_type,
        identity=record.identity.hex(),
        subject_spki=_hex32(record.subject_spki_sha256),
        issuer_spki=_hex32(record.issuer),
        serial=serial,
        issuer=issuer,
        subject=subject,
        issuer_cn=issuer_cn,
        subject_cn=list(names.cn),
        not_before=not_before,
        not_after=not_after,
        dns_names=list(names.dns),
        key_usage=list(usage.key_usage),
        extended_key_usage=[purpose_label(oid) for oid in usage.extended_key_usage],
        ca=record.ca,
        subordinate_ca=usage.subordinate_ca,
        code_signing=usage.code_signing,
    )
    return document


def _document(
    slug: str,
    leaf_index: int,
    coverage: dict[str, Any],
    grade: str,
    notes: list[str],
) -> dict[str, Any]:
    return {
        "schema": LEAF_SCHEMA,
        "may_claim_absent": False,
        "grade": grade,
        "limits": list(LIMITS),
        "coverage": coverage,
        "log_slug": slug,
        "leaf_index": leaf_index,
        "notes": notes,
        "entry_type": None,
        "identity": None,
        "serial": None,
        "issuer": None,
        "subject": None,
        "issuer_cn": [],
        "subject_cn": [],
        "not_before": None,
        "not_after": None,
        "dns_names": [],
        "key_usage": [],
        "extended_key_usage": [],
        "ca": None,
        "subordinate_ca": False,
        "code_signing": False,
    }


def _hex32(value: object) -> str | None:
    if isinstance(value, bytes) and len(value) == 32:
        return value.hex()
    return None


def _stamp(value: datetime.datetime) -> str:
    when = value if value.tzinfo is not None else value.replace(tzinfo=datetime.UTC)
    return when.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _embed_coverage(coverage: Mapping[str, Any]) -> dict[str, Any]:
    """Copy coverage and force the two flags this package is not allowed to raise."""
    if not isinstance(coverage, Mapping):
        return {
            "schema": COVER_SCHEMA,
            "state": "not-walked",
            "may_claim_absent": False,
            "logs": [],
        }
    embedded: dict[str, Any] = {}
    for key, value in coverage.items():
        if key == "logs" and isinstance(value, list):
            logs: list[dict[str, Any]] = []
            for item in value:
                if not isinstance(item, Mapping):
                    continue
                row = dict(item)
                row["complete"] = False
                logs.append(row)
            embedded["logs"] = logs
        elif key == "may_claim_absent":
            embedded["may_claim_absent"] = False
        else:
            embedded[key] = value
    embedded["may_claim_absent"] = False
    if "logs" not in embedded:
        embedded["logs"] = []
    return embedded
