"""`cl.query-index`: a sqlite index of stored leaves, holding no certificate bytes.

Each row is a pointer (`log_slug`, leaf index) back to a preserved leaf. `identity` is
`EntryRecord.identity` (SHA-256 of the TBSCertificate the log signed). `issuer` and
`subject_spki` are 32-byte SPKI SHA-256 digests, or NULL. `serial` is the signed
certificate's serial as lowercase hex with no `0x` prefix, or NULL when that value is not
an `int` greater than or equal to zero. `subject_cn` is the signed certificate's
subject common name, kept for display. `timestamp_ms` is the leaf's log timestamp and
`not_before_ms` is the signed certificate's notBefore, both milliseconds since
1970-01-01. `names` holds the DNS SANs from
`names.names_of(record.signed_certificate()).dns` and nothing else: a common name is not
a row in `names`.

A tile x509 entry names its issuer by certificate fingerprint. The SPKI hash is filled
from `issuers/<fingerprint>.der` only when that file's SHA-256 is `chain_fingerprints[0]`,
and `issuer_authenticated` stays 0. A precert's issuer is the leaf's issuer key hash, which
the record already marks authenticated.

`usage_flags` stores `ku:<bit>`, `eku:<dotted oid>`, and `subordinate-ca`, from
`keyuse.usage_of` on the signed certificate. `meta` records `schema`, `leaf_count`,
`name_count` and `built_utc`. The returned `logs`
count is the number of directories read, including a directory that contributed no leaves,
and it is not a `meta` row.
"""

from __future__ import annotations

import datetime
import hashlib
import json
import os
import sqlite3
import tempfile
import time
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from asn1core import Asn1Error, Certificate, parse_certificate
from ctspy.tiles import FULL_WIDTH

from .entries import EntryRecord, leaf_timestamp_ms
from .harvestio import CURSOR_SCHEMA, iter_entry_records, parse_log_id, preserve_receipt
from .keyuse import CODE_SIGNING_OID, usage_of
from .names import names_of
from .queryschema import INDEX_SCHEMA, connect
from .tileio import TILE_CURSOR_SCHEMA, iter_tile_leaves, load_tile_cursor
from .tiles import record_from_tile_leaf

__all__ = ["build_index", "fill_subject_common_names", "issuer_from_stored_der"]

_BATCH = 500
_INSERT_LEAF = (
    "INSERT INTO leaves ("
    "log_slug, leaf_index, identity, entry_type, issuer, "
    "issuer_authenticated, subject_spki, serial, subject_cn, timestamp_ms, not_before_ms"
    ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)"
)
_INSERT_NAME = "INSERT INTO names (name, log_slug, leaf_index) VALUES (?, ?, ?)"
_INSERT_FLAG = "INSERT INTO usage_flags (flag, log_slug, leaf_index) VALUES (?, ?, ?)"
_INSERT_META = "INSERT INTO meta (key, value) VALUES (?, ?)"

LeafRow = tuple[
    str,
    int,
    bytes,
    str,
    bytes | None,
    int,
    bytes | None,
    str | None,
    str | None,
    int | None,
    int | None,
]
NameRow = tuple[str, str, int]
FlagRow = tuple[str, str, int]


def build_index(
    slug_dirs: Sequence[Path],
    destination: Path,
    *,
    limit: int | None = None,
) -> dict[str, int]:
    """Rebuild `destination` from preserve slug directories.

    A directory whose cursor.json schema is `certledger.preserve-cursor/1` is read with
    `certledger.harvestio.iter_entry_records`. A directory whose schema is
    `certledger.preserve-tiles-cursor/1` is read with `certledger.tileio.iter_tile_leaves`
    and `certledger.tiles.record_from_tile_leaf`. `leaf_index` for a tile is
    `tile_index * ctspy.tiles.FULL_WIDTH + position` (the log index, not the tile number).
    `limit` caps leaves per directory. The file is written to a sibling temporary path and
    then replaced, so a failed build does not leave a half-updated destination.
    Return counts `leaves`, `names`, and `logs`.
    """
    if limit is not None and (isinstance(limit, bool) or not isinstance(limit, int) or limit < 0):
        raise ValueError("limit must be a non-negative integer")
    directories = [Path(path) for path in slug_dirs]
    destination.parent.mkdir(parents=True, exist_ok=True)
    descriptor, raw_name = tempfile.mkstemp(
        prefix=f".{destination.name}.",
        suffix=".building",
        dir=destination.parent,
    )
    os.close(descriptor)
    temporary = Path(raw_name)
    try:
        counts = _populate(temporary, directories, limit)
    except BaseException:
        _discard(temporary)
        raise
    try:
        temporary.replace(destination)
    except BaseException:
        _discard(temporary)
        raise
    return counts


def fill_subject_common_names(connection: sqlite3.Connection, entries: Path) -> int:
    """Write `subject_cn` for subordinate-CA and code-signing leaves that do not have one yet.

    The common name stays out of `names`. A leaf that parses and has no common name is
    stored as an empty string, so a later call does not read it again. Returns how many
    rows were written.
    """
    wanted: dict[str, set[int]] = {}
    rows = connection.execute(
        "SELECT l.log_slug AS log_slug, l.leaf_index AS leaf_index FROM leaves AS l "
        "JOIN usage_flags AS u ON u.log_slug = l.log_slug AND u.leaf_index = l.leaf_index "
        "WHERE l.subject_cn IS NULL AND u.flag IN ('subordinate-ca', ?)",
        (f"eku:{CODE_SIGNING_OID}",),
    ).fetchall()
    for row in rows:
        slug = row["log_slug"]
        index = row["leaf_index"]
        if isinstance(slug, str) and isinstance(index, int) and not isinstance(index, bool):
            wanted.setdefault(slug, set()).add(index)
    written = 0
    for slug, indexes in wanted.items():
        slug_dir = entries / slug
        if slug_dir.parent != entries or not slug_dir.is_dir():
            continue
        pending = set(indexes)
        ceiling = max(pending)
        try:
            schema = _cursor(slug_dir).get("schema")
            source = _open_records(slug_dir, schema)
        except (OSError, ValueError):
            continue
        if source is None:
            continue
        try:
            for record in source:
                index = record.index
                if isinstance(index, int) and index > ceiling:
                    break
                if not isinstance(index, int) or index not in pending:
                    continue
                connection.execute(
                    "UPDATE leaves SET subject_cn = ? WHERE log_slug = ? AND leaf_index = ?",
                    (_subject_cn(record.signed_certificate()) or "", slug, index),
                )
                written += 1
                pending.discard(index)
                if not pending:
                    break
        finally:
            _close(source)
    connection.commit()
    return written


def _open_records(slug_dir: Path, schema: object) -> Iterator[EntryRecord] | None:
    if schema == CURSOR_SCHEMA:
        return iter_entry_records(slug_dir)
    if schema != TILE_CURSOR_SCHEMA:
        return None
    cursor = load_tile_cursor(slug_dir)
    log_id = parse_log_id(cursor.get("log_id"))
    receipt = preserve_receipt(_origin(cursor), started_utc=_text(cursor.get("started_utc")))

    def _tiles() -> Iterator[EntryRecord]:
        tiles = iter_tile_leaves(slug_dir)
        try:
            for tile_index, position, tile_leaf in tiles:
                yield record_from_tile_leaf(
                    tile_leaf,
                    log_id=log_id,
                    index=tile_index * FULL_WIDTH + position,
                    receipt=receipt,
                )
        finally:
            _close(tiles)

    return _tiles()


def _not_before_ms(parsed: Certificate | None) -> int | None:
    """notBefore as milliseconds since 1970-01-01, or None when the certificate did not parse."""
    if parsed is None:
        return None
    moment = parsed.validity.not_before
    if not isinstance(moment, datetime.datetime):
        return None
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=datetime.UTC)
    elapsed = moment - datetime.datetime(1970, 1, 1, tzinfo=datetime.UTC)
    return (elapsed.days * 86_400 + elapsed.seconds) * 1000 + elapsed.microseconds // 1000


def _subject_cn(parsed: Certificate | None) -> str | None:
    if parsed is None:
        return None
    names = names_of(parsed).cn
    if not names:
        return None
    return ", ".join(names)


def issuer_from_stored_der(slug_dir: Path, fingerprint: bytes) -> bytes | None:
    """SHA-256 of the stored issuer's SPKI, or None when the file is not that fingerprint.

    `fingerprint` is 32 bytes. The file is `slug_dir / "issuers" / f"{fingerprint.hex()}.der"`.
    The hash of the file must equal `fingerprint`; a missing, unreadable, or different file
    returns None. A matching file is parsed strict DER, then DER with lenient values, then
    BER, and the result is SHA-256 of `subject_public_key_info`. This edge is
    unauthenticated: the caller stores `issuer_authenticated` as 0.
    """
    if len(fingerprint) != 32:
        return None
    path = slug_dir / "issuers" / f"{fingerprint.hex()}.der"
    try:
        data = path.read_bytes()
    except OSError:
        return None
    if hashlib.sha256(data).digest() != fingerprint:
        return None
    parsed = _read_certificate(data)
    if parsed is None:
        return None
    return hashlib.sha256(parsed.subject_public_key_info).digest()


class _Batches:
    """Leaf and name rows are flushed together so one certificate is not split across a crash."""

    def __init__(self, connection: sqlite3.Connection) -> None:
        self._connection = connection
        self._leaves: list[LeafRow] = []
        self._names: list[NameRow] = []
        self._flags: list[FlagRow] = []
        self.leaves = 0
        self.names = 0

    def add(self, leaf: LeafRow, names: tuple[str, ...], flags: tuple[str, ...]) -> None:
        self._leaves.append(leaf)
        self.leaves += 1
        slug, index = leaf[0], leaf[1]
        for name in names:
            self._names.append((name, slug, index))
            self.names += 1
        for flag in flags:
            self._flags.append((flag, slug, index))
        if len(self._leaves) >= _BATCH or len(self._names) >= _BATCH or len(self._flags) >= _BATCH:
            self.flush()

    def flush(self) -> None:
        if self._leaves:
            self._connection.executemany(_INSERT_LEAF, self._leaves)
            self._leaves.clear()
        if self._names:
            self._connection.executemany(_INSERT_NAME, self._names)
            self._names.clear()
        if self._flags:
            self._connection.executemany(_INSERT_FLAG, self._flags)
            self._flags.clear()


def _populate(path: Path, directories: Sequence[Path], limit: int | None) -> dict[str, int]:
    connection = connect(path)
    try:
        # The temporary file is discarded unless replace succeeds, so a journal beside it
        # must not be a second file the next run could mistake for the index.
        connection.execute("PRAGMA journal_mode = DELETE")
        batches = _Batches(connection)
        for slug_dir in directories:
            _index_directory(slug_dir, limit, batches)
        batches.flush()
        built = datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        connection.executemany(
            _INSERT_META,
            (
                ("schema", INDEX_SCHEMA),
                ("leaf_count", str(batches.leaves)),
                ("name_count", str(batches.names)),
                ("built_utc", built),
            ),
        )
        connection.commit()
        return {"leaves": batches.leaves, "names": batches.names, "logs": len(directories)}
    finally:
        connection.close()


def _index_directory(slug_dir: Path, limit: int | None, batches: _Batches) -> None:
    if not slug_dir.is_dir():
        raise FileNotFoundError(f"no entry store directory at {slug_dir}")
    schema = _cursor(slug_dir).get("schema")
    if schema == CURSOR_SCHEMA:
        _index_entries(slug_dir.name, slug_dir, limit, batches)
        return
    if schema == TILE_CURSOR_SCHEMA:
        _index_tiles(slug_dir.name, slug_dir, limit, batches)
        return
    raise ValueError(f"{slug_dir / 'cursor.json'}: schema is {schema!r}")


def _index_entries(slug: str, slug_dir: Path, limit: int | None, batches: _Batches) -> None:
    records = iter_entry_records(slug_dir)
    try:
        for seen, record in enumerate(records):
            if limit is not None and seen >= limit:
                break
            leaf, names, flags = _leaf_row(slug, slug_dir, record)
            batches.add(leaf, names, flags)
    finally:
        # Stopping at `limit` must close the shard the reader still has open.
        _close(records)


def _index_tiles(slug: str, slug_dir: Path, limit: int | None, batches: _Batches) -> None:
    # load_tile_cursor refuses a get-entries cursor. transport_verified is not read:
    # preserve_receipt stays unauthenticated, and this function does not set the flag.
    cursor = load_tile_cursor(slug_dir)
    log_id = parse_log_id(cursor.get("log_id"))
    receipt = preserve_receipt(
        _origin(cursor),
        started_utc=_text(cursor.get("started_utc")),
    )
    tiles = iter_tile_leaves(slug_dir)
    try:
        for seen, (tile_index, position, tile_leaf) in enumerate(tiles):
            if limit is not None and seen >= limit:
                break
            # The stored index is the leaf's position in the log.
            leaf_index = tile_index * FULL_WIDTH + position
            record = record_from_tile_leaf(
                tile_leaf, log_id=log_id, index=leaf_index, receipt=receipt
            )
            leaf, names, flags = _leaf_row(slug, slug_dir, record)
            batches.add(leaf, names, flags)
    finally:
        # Stopping at `limit` must not continue into tiles that were not asked for.
        _close(tiles)


def _leaf_row(
    slug: str, slug_dir: Path, record: EntryRecord
) -> tuple[LeafRow, tuple[str, ...], tuple[str, ...]]:
    identity = record.identity
    if len(identity) != 32:
        raise ValueError(f"{slug} index {record.index}: identity is {len(identity)} bytes, not 32")
    issuer, authenticated = _issuer(slug_dir, record)
    parsed = record.signed_certificate()
    row: LeafRow = (
        slug,
        record.index,
        identity,
        record.entry_type,
        issuer,
        authenticated,
        _bytes32(record.subject_spki_sha256),
        _serial(record),
        _subject_cn(parsed),
        leaf_timestamp_ms(record.leaf),
        _not_before_ms(parsed),
    )
    # DNS SANs only. The common name is subject_cn on the leaf row, not a name-index entry.
    flags = usage_of(parsed, ca=record.ca).flags()
    return row, names_of(parsed).dns, flags


def _issuer(slug_dir: Path, record: EntryRecord) -> tuple[bytes | None, int]:
    """The issuer SPKI hash and 0 or 1 for `issuer_authenticated`.

    The record's own issuer is kept, including a precert's authenticated issuer key hash.
    A tile x509 record has no issuer SPKI, only certificate fingerprints, so the first
    fingerprint is resolved through `issuer_from_stored_der` and stored unauthenticated.
    """
    issuer = _bytes32(record.issuer)
    if issuer is not None:
        return issuer, 1 if record.issuer_authenticated else 0
    if record.chain_fingerprints:
        found = issuer_from_stored_der(slug_dir, record.chain_fingerprints[0])
        if found is not None:
            return found, 0
    return None, 0


def _serial(record: EntryRecord) -> str | None:
    """Lowercase hex, no `0x`, or None when the signed certificate has no non-negative int serial."""
    parsed = record.signed_certificate()
    if parsed is None:
        return None
    serial = parsed.serial
    if isinstance(serial, int) and serial >= 0:
        return format(serial, "x")
    return None


def _bytes32(value: bytes | None) -> bytes | None:
    if value is not None and len(value) == 32:
        return value
    return None


def _origin(cursor: dict[str, Any]) -> str:
    """The preserve receipt's origin: the tile monitoring URL, else the cursor's origin."""
    monitoring = cursor.get("monitoring_url")
    if isinstance(monitoring, str):
        return monitoring
    origin = cursor.get("origin")
    if isinstance(origin, str):
        return origin
    return ""


def _text(value: object) -> str | None:
    if isinstance(value, str):
        return value
    return None


def _read_certificate(certificate: bytes) -> Certificate | None:
    """Strict DER, then DER with lenient values, then BER. The same order `catalog._read` uses."""
    for der, lenient in ((True, False), (True, True), (False, False)):
        try:
            return parse_certificate(certificate, der=der, lenient_values=lenient)
        except Asn1Error:
            continue
    return None


def _cursor(slug_dir: Path) -> dict[str, Any]:
    """The cursor object, retried the way the preserve readers retry a torn replace."""
    path = slug_dir / "cursor.json"
    payload = _load_json(path)
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: cursor is {type(payload).__name__}, not an object")
    return payload


def _load_json(path: Path) -> Any:
    last: OSError | json.JSONDecodeError | UnicodeError | None = None
    for attempt in range(1, 4):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise
        except (OSError, json.JSONDecodeError, UnicodeError) as exc:
            last = exc
            if attempt < 3:
                time.sleep(0.05)
    if last is None:
        raise ValueError(f"{path}: unreadable")
    raise ValueError(f"{path}: {type(last).__name__}: {last}") from last


def _close(source: object) -> None:
    """Close a generator reader. An iterator with no `close` method is left as it is."""
    close = getattr(source, "close", None)
    if callable(close):
        close()


def _discard(path: Path) -> None:
    """Remove a temporary index and a sqlite journal or wal left beside it."""
    for candidate in (
        path,
        Path(str(path) + "-journal"),
        Path(str(path) + "-wal"),
        Path(str(path) + "-shm"),
    ):
        candidate.unlink(missing_ok=True)
