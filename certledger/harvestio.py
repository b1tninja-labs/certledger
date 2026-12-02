"""Read preserve shards: ``shard-*.cle1`` under one log's entry directory.

``tools/preserve_beginnings.py`` appends length-prefixed records while it downloads. This module
only reads. It does not resolve ``CERTLEDGER_DATA``; callers pass a path (tools use
``certledger.datapath.data_root``).

One record is the magic ``CLE1``, then ``struct`` format ``>QII`` (index as u64, leaf length as
u32, extra length as u32), then that many leaf bytes and extra bytes. Those two fields are the
base64-decoded ``leaf_input`` and ``extra_data`` of one ``get-entries`` element. A record is
yielded only when every one of those bytes is present. A short tail raises
:class:`HarvestFormatError` instead of a short leaf: the length is the framing that was written,
and fewer bytes would be a different entry than the one stored. A bad byte does not resync the
reader onto a later magic; that would turn a torn length into an entry the log did not serve.

Nothing here decides that the bytes are genuine. The preserve cursor's ``transport_verified`` is
false, and :func:`preserve_receipt` keeps that fact: ``path_id`` is ``tool:preserve`` and
``trust_class`` is ``unauthenticated``. A stored file is not a log signature. Checking a signed
tree head stays with the code that accepts heads.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import json
import re
import struct
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any, BinaryIO

from .entries import EntryRecord
from .errors import CertLedgerError
from .receipt import Receipt

__all__ = [
    "CURSOR_SCHEMA",
    "RECORD_MAGIC",
    "Cle1Record",
    "HarvestFormatError",
    "iter_cle1_file",
    "iter_entry_records",
    "iter_entry_store",
    "load_cursor",
    "parse_log_id",
    "preserve_receipt",
    "record_from_cle1",
]

CURSOR_SCHEMA = "certledger.preserve-cursor/1"
RECORD_MAGIC = b"CLE1"
#: One capture tool, same shape as ``tool:corpus`` on the entry-corpus fixture.
PRESERVE_PATH_ID = "tool:preserve"
# HTTP completed is not a trust decision. The cursor records transport_verified false; the receipt
# records the same fact as an unauthenticated trust class, which is what the corpus tool does.
PRESERVE_TRUST_CLASS = "unauthenticated"

_HEADER = struct.Struct(">QII")
_CHUNK = 1024 * 1024
_SHARD_NAME = re.compile(r"shard-(\d+)\.cle1\Z")
_HEX_LOG_ID = re.compile(r"[0-9a-fA-F]{64}\Z")
# urlsafe_b64decode has no validate flag. Refuse a non-alphabet before calling it.
_URLSAFE_LOG_ID = re.compile(r"[A-Za-z0-9_-]*={0,2}\Z")

Cle1Record = tuple[int, bytes, bytes]


class HarvestFormatError(CertLedgerError):
    """A ``.cle1`` shard or preserve cursor is not the format this reader accepts.

    Includes a record whose declared body is not all present. That tail is not returned as a
    shorter leaf.
    """


def iter_cle1_file(path: Path) -> Iterator[Cle1Record]:
    """Yield ``(index, leaf, extra)`` from one shard, in file order.

    Opened read-only and read in bounded chunks, so a large shard is not loaded whole. Stopping
    the iterator closes the file. Reading the shard a preserve process currently appends is safe
    up to the last complete record; the incomplete tail raises :class:`HarvestFormatError`.
    """
    with path.open("rb") as handle:
        offset = 0
        while True:
            magic = _read_exact(handle, len(RECORD_MAGIC))
            if magic is None:
                return
            if magic != RECORD_MAGIC:
                if len(magic) != len(RECORD_MAGIC):
                    raise HarvestFormatError(f"{path}: truncated header at offset {offset}")
                raise HarvestFormatError(f"{path}: bad magic at offset {offset}")
            header = _read_exact(handle, _HEADER.size)
            if header is None or len(header) != _HEADER.size:
                raise HarvestFormatError(f"{path}: truncated header at offset {offset}")
            index, leaf_len, extra_len = _HEADER.unpack(header)
            leaf = _read_part(handle, leaf_len, path=path, offset=offset, what="leaf")
            extra = _read_part(handle, extra_len, path=path, offset=offset, what="extra")
            yield index, leaf, extra
            offset += len(RECORD_MAGIC) + _HEADER.size + leaf_len + extra_len


def iter_entry_store(slug_dir: Path) -> Iterator[Cle1Record]:
    """Yield every record under ``slug_dir``, shard by shard.

    ``shard-*.cle1`` in that directory only, ordered by the integer in the file name
    (``shard-000000.cle1`` before ``shard-000001.cle1``). Other files, including a ``.cle1`` that
    is not a shard and anything in a subdirectory, are left untouched.
    """
    if not slug_dir.is_dir():
        raise FileNotFoundError(f"no entry store directory at {slug_dir}")
    for path in _shard_paths(slug_dir):
        yield from iter_cle1_file(path)


def load_cursor(slug_dir: Path) -> dict[str, Any]:
    """The preserve cursor for ``slug_dir``.

    Retries a torn read: the writer replaces ``cursor.json`` via a temporary file, and a reader
    can observe one failed open. A missing file is reported immediately. The schema must be
    :data:`CURSOR_SCHEMA`; a tile cursor is a different store and is refused here.
    """
    path = slug_dir / "cursor.json"
    payload = _load_json(path)
    if not isinstance(payload, dict):
        raise HarvestFormatError(f"{path}: cursor is {type(payload).__name__}, not an object")
    schema = payload.get("schema")
    if schema != CURSOR_SCHEMA:
        raise HarvestFormatError(f"{path}: schema is {schema!r}, not {CURSOR_SCHEMA!r}")
    return payload


def parse_log_id(value: object) -> bytes:
    """The 32-byte log id stored on a preserve cursor.

    The Chrome log list writes standard base64. Hex (64 digits) and URL-safe base64 are accepted
    so a value already printed either way can be passed back. Anything else is refused: a short
    decode must not become the id the records are filed under.
    """
    if isinstance(value, bytes):
        raw = value
    elif isinstance(value, str) and _HEX_LOG_ID.fullmatch(value.strip()):
        raw = bytes.fromhex(value.strip())
    elif isinstance(value, str):
        raw = _decode_log_id(value.strip())
    else:
        raise HarvestFormatError(f"log_id is {type(value).__name__}, not a 32-byte id")
    if len(raw) != 32:
        raise HarvestFormatError(f"log_id is {len(raw)} bytes, not 32")
    return raw


def preserve_receipt(origin: str = "", *, started_utc: str | None = None) -> Receipt:
    """Receipt for bytes a preserve run stored. Transport is not verified.

    ``trust_class`` is ``unauthenticated`` because the cursor's ``transport_verified`` is false
    and this reader does not upgrade it. ``status`` is 200 for the same reason the corpus tool
    receipt says 200: the tool stored the entry from a completed ``get-entries``. The response
    hash stays empty because the HTTP body is not what the shard holds.
    """
    when = started_utc if started_utc else _utc_now()
    base = origin.rstrip("/")
    target = f"GET {base}/ct/v1/get-entries" if base else "GET /ct/v1/get-entries"
    return Receipt(
        path_id=PRESERVE_PATH_ID,
        vantage="local:certledger-tools:unknown-as",
        trust_class=PRESERVE_TRUST_CLASS,
        request_target=target,
        started_utc=when,
        duration_ms=0,
        status=200,
        response_sha256=None,
        response_bytes=None,
    )


def record_from_cle1(
    index: int,
    leaf: bytes,
    extra: bytes,
    *,
    log_id: bytes,
    receipt: Receipt | None = None,
    origin: str | None = None,
    started_utc: str | None = None,
) -> EntryRecord:
    """One :class:`EntryRecord` for a shard record, through :meth:`EntryRecord.from_bytes`.

    ``leaf`` and ``extra`` are passed through as the log served them. A caller-supplied
    ``receipt`` is kept; otherwise the receipt is :func:`preserve_receipt` (``tool:preserve``,
    transport not verified).
    """
    if receipt is None:
        receipt = preserve_receipt(origin or "", started_utc=started_utc)
    return EntryRecord.from_bytes(
        log_id=log_id,
        index=index,
        leaf_input=leaf,
        extra_data=extra,
        receipt=receipt,
    )


def iter_entry_records(slug_dir: Path) -> Iterator[EntryRecord]:
    """Records for every shard entry, with the cursor's log id and one preserve receipt.

    The cursor's ``transport_verified`` flag is not consulted. A true value in that file would
    still be an unauthenticated receipt: the flag is the tool's own note, not a trust decision
    this reader is allowed to promote.
    """
    cursor = load_cursor(slug_dir)
    log_id = parse_log_id(cursor.get("log_id"))
    origin = cursor.get("origin")
    started = cursor.get("started_utc")
    receipt = preserve_receipt(
        origin if isinstance(origin, str) else "",
        started_utc=started if isinstance(started, str) else None,
    )
    for index, leaf, extra in iter_entry_store(slug_dir):
        yield record_from_cle1(index, leaf, extra, log_id=log_id, receipt=receipt)


def _shard_paths(slug_dir: Path) -> list[Path]:
    paths = [path for path in slug_dir.glob("shard-*.cle1") if path.is_file()]

    def key(path: Path) -> tuple[int, str]:
        match = _SHARD_NAME.fullmatch(path.name)
        if match is None:
            return (10**18, path.name)
        return (int(match.group(1)), path.name)

    paths.sort(key=key)
    return paths


def _read_exact(handle: BinaryIO, count: int) -> bytes | None:
    """``count`` bytes, or a short buffer, or None at EOF before any byte of this read.

    Chunked so a corrupt length cannot ask the runtime for a multi-gigabyte buffer when the file
    ends first. A body that really is that long is still returned whole.
    """
    if count == 0:
        return b""
    chunks: list[bytes] = []
    remaining = count
    while remaining:
        block = handle.read(min(remaining, _CHUNK))
        if not block:
            break
        chunks.append(block)
        remaining -= len(block)
    if not chunks:
        return None
    return b"".join(chunks)


def _read_part(handle: BinaryIO, count: int, *, path: Path, offset: int, what: str) -> bytes:
    got = _read_exact(handle, count)
    have = 0 if got is None else len(got)
    if have != count:
        raise HarvestFormatError(
            f"{path}: truncated {what} at offset {offset}: have {have}, need {count}"
        )
    return b"" if got is None else got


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
        raise HarvestFormatError(f"{path}: unreadable")
    raise HarvestFormatError(f"{path}: {type(last).__name__}: {last}") from last


def _decode_log_id(text: str) -> bytes:
    if not text:
        raise HarvestFormatError("log_id is empty")
    padded = text + "=" * (-len(text) % 4)
    try:
        return base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error) as standard_error:
        if _URLSAFE_LOG_ID.fullmatch(padded) is None:
            raise HarvestFormatError(
                f"log_id is not base64 or hex: {standard_error}"
            ) from standard_error
        try:
            return base64.urlsafe_b64decode(padded)
        except (ValueError, binascii.Error) as exc:
            raise HarvestFormatError(f"log_id is not base64 or hex: {exc}") from exc


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
