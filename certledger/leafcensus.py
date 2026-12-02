"""Census of leaf public keys over preserved CLE1 shards and static-CT data tiles.

This is the first useful extraction path for ``cl.leaf-corpus``. It is not the emitm record
writer. ``curve_id``, the flags bit layout, the source encoding and how a 32-byte coordinate sits
in a 48-byte field are still unset (HARVEST-PLAN.md, "Leaf collection for weak-key screening"),
so nothing here emits a fixed-width shard. What it does:

- read ``shard-*.cle1`` through :func:`certledger.harvestio.iter_cle1_file` (a short tail, the
  shape of a shard a downloader is still appending, stops the read and is resumed later);
- read ``tiles/tile-data-*.bin`` through ``ctspy.tiles.parse_data_tile`` and
  :func:`certledger.tiles.record_from_tile_leaf`;
- take each leaf's subject SPKI from the signed leaf (a precert's TBS, never the unsigned
  precertificate in ``extra_data``) and call ``asn1core.keys.key_material(..., lenient=True)``;
- count by ``curve_name``, RSA modulus bit length and family;
- write ``key-census.json``. P-521, RSA, compressed points, unnamed curves and other keys can
  also be written as concatenated SubjectPublicKeyInfo PEM, with a
  ``certledger.leaf-shard-meta/1`` sidecar that says it is that PEM and not a records shard.

No verdict about key strength is stored. A defect ``key_material`` reports under ``lenient=True``
(a negative RSA modulus) is counted by its rule name. Findings belong to keyproof.

A run commits when it ends, and every ``checkpoint_every`` new leaves. The cursor is the state
file written last, so a crash retries the uncommitted leaves and does not double-count.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from asn1core.keys import (
    EcKeyMaterial,
    PublicKeyError,
    RawKeyMaterial,
    RsaKeyMaterial,
    key_material,
)
from ctspy.errors import CtspyError
from ctspy.tiles import FULL_WIDTH, parse_data_tile

from certledger import __version__
from certledger.entries import EntryRecord
from certledger.harvestio import (
    CURSOR_SCHEMA,
    HarvestFormatError,
    iter_cle1_file,
    load_cursor,
    parse_log_id,
    preserve_receipt,
    record_from_cle1,
)
from certledger.leafmeta import SCHEMA as META_SCHEMA
from certledger.leafmeta import UNSCREENABLE, render, validate
from certledger.receipt import Receipt
from certledger.tiles import record_from_tile_leaf

__all__ = [
    "CENSUS_SCHEMA",
    "CensusRun",
    "Observation",
    "classify_spki",
    "format_report",
    "observe_record",
    "run_census",
]

CENSUS_SCHEMA = "certledger.key-census/1"
STATE_SCHEMA = "certledger.key-census-state/1"
TILE_CURSOR_SCHEMA = "certledger.preserve-tiles-cursor/1"
CENSUS_NAME = "key-census.json"
STATE_NAME = "census-state.json"
PEM_NAME = "unscreenable.pem"
SOURCES_NAME = "unscreenable.sources.jsonl"
META_NAME = "unscreenable.meta.json"

_SHARD_NAME = re.compile(r"shard-(\d+)\.cle1\Z")
_TILE_NAME = re.compile(r"tile-data-(\d+)(?:\.p(\d+))?\.bin\Z")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_SCREENABLE = frozenset({"P-256", "P-384"})
_UNSCREENABLE = frozenset(UNSCREENABLE)

_LIMITS = (
    "counts cover the entries read so far, not the whole log",
    "unlogged issuance is invisible to CT",
    "distinct keys are the SHA-256 of the leaf subject SPKI from the signed leaf; "
    "a precert is the leaf TBS, not the unsigned precertificate in extra_data",
    "curve names are asn1core curve_name strings and RSA sizes are modulus bit lengths; "
    "neither is an emitm curve_id",
    "no fixed-width records were written: curve_id, flags and source encoding are unset",
    "no weak-key verdict is stored; findings belong to keyproof",
    "compressed EC points are unscreenable even when the curve is P-256 or P-384",
    "the PEM fallback, when present, is concatenated SubjectPublicKeyInfo of unscreenable "
    "keys only (P-521, RSA, compressed, unknown-curve, other), not certificates and not "
    "the screenable P-256 or P-384 keys",
)


@dataclass(frozen=True, slots=True)
class Observation:
    """One leaf's key, or the reason it had none. ``screenable`` and ``unscreenable`` are exclusive."""

    index: int
    entry_type: str
    ca: bool | None
    spki: bytes | None
    spki_sha256: bytes | None
    family: str | None
    curve_name: str | None
    modulus_bits: int | None
    compressed: bool
    screenable: str | None
    unscreenable: str | None
    defect_rules: tuple[str, ...]
    parse_issue: str | None


@dataclass(frozen=True, slots=True)
class LogContext:
    """What the preserve cursor says about the log. Missing fields stay missing; they are not invented."""

    slug: str
    description: str | None
    log_id: bytes | None
    url: str | None
    tree_size: int | None
    root_hash_hex: str | None
    timestamp_ms: int | None
    head_verified: bool
    collected_first: str | None
    collected_last: str | None
    kind: str


@dataclass
class _Tally:
    spki: bytes
    family: str
    curve_name: str | None
    modulus_bits: int | None
    unscreenable: str
    leaves: int
    ca_leaves: int
    first_index: int
    last_index: int
    defect_rules: tuple[str, ...]


@dataclass
class _State:
    entries_read: int = 0
    unreadable: int = 0
    ca_certificates: int = 0
    contiguous: bool = True
    index_start: int | None = None
    index_end: int | None = None
    by_entry_type: dict[str, int] = field(default_factory=dict)
    leaves_by_family: dict[str, int] = field(default_factory=dict)
    distinct_by_family: dict[str, int] = field(default_factory=dict)
    leaves_by_curve: dict[str, int] = field(default_factory=dict)
    distinct_by_curve: dict[str, int] = field(default_factory=dict)
    leaves_by_rsa: dict[str, int] = field(default_factory=dict)
    distinct_by_rsa: dict[str, int] = field(default_factory=dict)
    screenable_distinct: dict[str, int] = field(default_factory=dict)
    unscreenable_distinct: dict[str, int] = field(default_factory=dict)
    leaves_unscreenable: dict[str, int] = field(default_factory=dict)
    compressed_leaves_by_curve: dict[str, int] = field(default_factory=dict)
    defect_rules: dict[str, int] = field(default_factory=dict)
    seen: set[bytes] = field(default_factory=set)
    unscreenable: dict[str, _Tally] = field(default_factory=dict)
    cle1_shard: str | None = None
    cle1_consumed: int = 0
    tile_name: str | None = None
    tile_consumed: int = 0
    files: dict[str, dict[str, Any]] = field(default_factory=dict)
    last_stop: str | None = None

    def add(self, obs: Observation) -> None:
        self.entries_read += 1
        self._note_index(obs.index)
        _bump(self.by_entry_type, obs.entry_type)
        if obs.ca is True:
            self.ca_certificates += 1
        if obs.spki_sha256 is None or obs.family is None:
            self.unreadable += 1
            return
        _bump(self.leaves_by_family, obs.family)
        if obs.family == "ec":
            curve_key = obs.curve_name or "unnamed"
            _bump(self.leaves_by_curve, curve_key)
            if obs.compressed:
                _bump(self.compressed_leaves_by_curve, curve_key)
        if obs.modulus_bits is not None:
            _bump(self.leaves_by_rsa, str(obs.modulus_bits))
        if obs.unscreenable:
            _bump(self.leaves_unscreenable, obs.unscreenable)
        if obs.spki_sha256 in self.seen:
            self._repeat(obs)
            return
        self.seen.add(obs.spki_sha256)
        _bump(self.distinct_by_family, obs.family)
        if obs.family == "ec":
            _bump(self.distinct_by_curve, obs.curve_name or "unnamed")
        if obs.modulus_bits is not None:
            _bump(self.distinct_by_rsa, str(obs.modulus_bits))
        if obs.screenable:
            _bump(self.screenable_distinct, obs.screenable)
        if obs.unscreenable:
            _bump(self.unscreenable_distinct, obs.unscreenable)
            for rule in obs.defect_rules:
                _bump(self.defect_rules, rule)
        if obs.unscreenable and obs.spki is not None:
            digest = obs.spki_sha256.hex()
            self.unscreenable[digest] = _Tally(
                spki=obs.spki,
                family=obs.family,
                curve_name=obs.curve_name,
                modulus_bits=obs.modulus_bits,
                unscreenable=obs.unscreenable,
                leaves=1,
                ca_leaves=1 if obs.ca is True else 0,
                first_index=obs.index,
                last_index=obs.index,
                defect_rules=obs.defect_rules,
            )

    def _repeat(self, obs: Observation) -> None:
        if obs.spki_sha256 is None or not obs.unscreenable:
            return
        tally = self.unscreenable.get(obs.spki_sha256.hex())
        if tally is None:
            return
        tally.leaves += 1
        tally.last_index = obs.index
        if obs.ca is True:
            tally.ca_leaves += 1

    def _note_index(self, index: int) -> None:
        if self.index_start is None or self.index_end is None:
            self.index_start = index
            self.index_end = index + 1
            self.contiguous = True
            return
        if index != self.index_end:
            self.contiguous = False
        if index < self.index_start:
            self.index_start = index
        if index + 1 > self.index_end:
            self.index_end = index + 1


@dataclass(frozen=True, slots=True)
class CensusRun:
    """The census document, the text report, and the process status (0, or 1 on a hard read error)."""

    document: dict[str, Any]
    report: str
    exit_code: int


def classify_spki(spki: bytes) -> Observation:
    """Classify one SPKI. ``lenient=True`` so a negative RSA modulus is a counted defect, not a drop.

    The returned observation has index ``-1`` and entry type ``spki``: callers that have a leaf
    copy the fields onto their own observation. ``PublicKeyError`` propagates; a leaf walk catches
    it and counts the leaf unreadable.
    """
    material = key_material(spki, lenient=True)
    family, curve, bits, compressed, screenable, unscreenable, rules = _class_of(material)
    return Observation(
        index=-1,
        entry_type="spki",
        ca=None,
        spki=spki,
        spki_sha256=hashlib.sha256(spki).digest(),
        family=family,
        curve_name=curve,
        modulus_bits=bits,
        compressed=compressed,
        screenable=screenable,
        unscreenable=unscreenable,
        defect_rules=rules,
        parse_issue=None,
    )


def observe_record(record: EntryRecord) -> Observation:
    """The leaf key of one ``EntryRecord``, from ``signed_certificate`` and :func:`classify_spki`."""
    index = record.index
    entry_type = record.entry_type
    ca = record.ca
    issue = record.parse_issue
    signed = record.signed_certificate()
    if signed is None:
        return _unreadable(index, entry_type, ca, issue or "no signed certificate")
    spki = signed.subject_public_key_info
    if not isinstance(spki, bytes) or not spki:
        return _unreadable(index, entry_type, ca, issue or "signed certificate has no SPKI")
    try:
        classified = classify_spki(spki)
    except PublicKeyError as exc:
        return _unreadable(index, entry_type, ca, f"PublicKeyError: {exc}")
    return Observation(
        index=index,
        entry_type=entry_type,
        ca=ca,
        spki=classified.spki,
        spki_sha256=classified.spki_sha256,
        family=classified.family,
        curve_name=classified.curve_name,
        modulus_bits=classified.modulus_bits,
        compressed=classified.compressed,
        screenable=classified.screenable,
        unscreenable=classified.unscreenable,
        defect_rules=classified.defect_rules,
        parse_issue=None,
    )


def run_census(
    entry_dir: Path,
    out_dir: Path,
    *,
    limit: int | None = None,
    command: str,
    write_pem: bool = True,
    fresh: bool = False,
    checkpoint_every: int = 2000,
    on_progress: Callable[[int], None] | None = None,
) -> CensusRun:
    """Read up to ``limit`` new leaves (``None`` reads until the stored bytes run out) and commit.

    ``limit`` counts leaves newly read this call, not the total already in the state. ``fresh``
    ignores the state and reads from the first shard or tile again.
    """
    if limit is not None and limit < 0:
        raise ValueError("limit must be >= 0")
    context = _load_context(entry_dir)
    state = _State() if fresh else _load_state(out_dir / STATE_NAME)
    before = state.entries_read
    receipt = preserve_receipt(
        context.url or "",
        started_utc=context.collected_first,
    )
    log_id = context.log_id if context.log_id is not None else bytes(32)
    remaining = limit
    stop_code = 0

    def commit() -> None:
        _commit(
            out_dir,
            state,
            context,
            command=command,
            write_pem=write_pem,
            entries_this_run=state.entries_read - before,
        )

    def note(produced_total: int) -> None:
        if on_progress is not None and produced_total and produced_total % 500 == 0:
            on_progress(produced_total)

    if _has_shards(entry_dir):
        stop_code = _read_shards(
            entry_dir,
            state,
            log_id=log_id,
            receipt=receipt,
            remaining=remaining,
            checkpoint_every=checkpoint_every,
            commit=commit,
            note=note,
            produced_base=0,
        )
        if limit is not None:
            remaining = limit - (state.entries_read - before)
    # A torn CLE1 tail is the live downloader. Do not skip ahead into tiles past it.
    if (
        stop_code == 0
        and state.last_stop is None
        and (remaining is None or remaining > 0)
        and _has_tiles(entry_dir)
    ):
        stop_code = _read_tiles(
            entry_dir,
            state,
            log_id=log_id,
            receipt=receipt,
            remaining=remaining,
            checkpoint_every=checkpoint_every,
            commit=commit,
            note=note,
            produced_base=state.entries_read - before,
        )
    commit()
    loaded = json.loads((out_dir / CENSUS_NAME).read_text(encoding="utf-8"))
    if not isinstance(loaded, dict):
        raise RuntimeError("key-census.json is not an object")
    return CensusRun(document=loaded, report=format_report(loaded), exit_code=stop_code)


def format_report(document: dict[str, Any]) -> str:
    """The curve, RSA and family histograms, plus whether a records shard was written (it was not)."""
    slug = document.get("slug", "")
    lines = [
        f"{slug}: entries={document.get('entries_read')} "
        f"this_run={document.get('entries_this_run')} "
        f"distinct_keys={document.get('distinct_keys')} "
        f"unreadable={document.get('unreadable')} "
        f"ca_certificates={document.get('ca_certificates')}"
    ]
    _section(lines, "curve_name (leaves)", document.get("leaves_by_curve_name"))
    _section(lines, "rsa modulus_bits (leaves)", document.get("leaves_by_rsa_modulus_bits"))
    _section(lines, "family (leaves)", document.get("leaves_by_family"))
    _section(lines, "entry_type (leaves)", document.get("by_entry_type"))
    _section(lines, "screenable distinct (P-256, P-384)", document.get("screenable_distinct"))
    _section(lines, "unscreenable distinct", document.get("unscreenable_distinct"))
    compressed = document.get("compressed_leaves_by_curve")
    if isinstance(compressed, dict) and compressed:
        _section(lines, "compressed leaves by curve (also counted unscreenable)", compressed)
    lines.append("  records: not emitted (curve_id, flags and source encoding are unset)")
    pem = document.get("pem_fallback")
    if isinstance(pem, dict):
        lines.append(
            f"  pem: {pem.get('name')} distinct={pem.get('distinct_keys')} "
            f"sha256={pem.get('sha256')}"
        )
    else:
        lines.append("  pem: none (no unscreenable keys in the entries read)")
    meta = document.get("meta")
    if isinstance(meta, dict):
        lines.append(f"  meta: {meta.get('name')} ({META_SCHEMA}, valid)")
    else:
        lines.append(f"  meta: not written ({document.get('meta_skipped')})")
    stopped = document.get("stopped")
    if isinstance(stopped, str) and stopped:
        lines.append(f"  stopped: {stopped}")
    return "\n".join(lines)


def _class_of(
    material: EcKeyMaterial | RsaKeyMaterial | RawKeyMaterial,
) -> tuple[str, str | None, int | None, bool, str | None, str | None, tuple[str, ...]]:
    """family, curve_name, modulus_bits, compressed, screenable, unscreenable, defect rules."""
    if isinstance(material, EcKeyMaterial):
        curve = material.curve_name
        if material.compressed:
            return "ec", curve, None, True, None, "compressed", ()
        if curve in _SCREENABLE:
            return "ec", curve, None, False, curve, None, ()
        if curve == "P-521":
            return "ec", curve, None, False, None, "P-521", ()
        if curve is None:
            return "ec", None, None, False, None, "unknown-curve", ()
        return "ec", curve, None, False, None, "other", ()
    if isinstance(material, RsaKeyMaterial):
        rules = tuple(defect.rule for defect in material.defects)
        return "rsa", None, material.modulus_bits, False, None, "rsa", rules
    family = (
        material.family if material.family in {"eddsa", "montgomery", "ml-dsa", "dsa"} else "other"
    )
    return family, None, None, False, None, "other", ()


def _unreadable(index: int, entry_type: str, ca: bool | None, issue: str) -> Observation:
    return Observation(
        index=index,
        entry_type=entry_type,
        ca=ca,
        spki=None,
        spki_sha256=None,
        family=None,
        curve_name=None,
        modulus_bits=None,
        compressed=False,
        screenable=None,
        unscreenable=None,
        defect_rules=(),
        parse_issue=issue,
    )


def _bump(counts: dict[str, int], key: str | None) -> None:
    if key is None:
        return
    counts[key] = counts.get(key, 0) + 1


def _read_shards(
    entry_dir: Path,
    state: _State,
    *,
    log_id: bytes,
    receipt: Receipt,
    remaining: int | None,
    checkpoint_every: int,
    commit: Callable[[], None],
    note: Callable[[int], None],
    produced_base: int,
) -> int:
    shards = _shard_paths(entry_dir)
    start = 0
    if state.cle1_shard is not None:
        names = [path.name for path in shards]
        if state.cle1_shard in names:
            start = names.index(state.cle1_shard)
    produced = produced_base
    for path in shards[start:]:
        skip = state.cle1_consumed if path.name == state.cle1_shard else 0
        status, consumed, added, code = _consume_cle1(
            path,
            skip=skip,
            limit=remaining,
            log_id=log_id,
            receipt=receipt,
            state=state,
        )
        state.cle1_shard = path.name
        state.cle1_consumed = max(consumed, skip)
        state.files[path.name] = {"records_consumed": consumed, "status": status}
        produced += added
        note(produced)
        if checkpoint_every > 0 and added and produced % checkpoint_every == 0:
            commit()
        if remaining is not None:
            remaining -= added
        if status == "limit":
            state.last_stop = None
            return 0
        if status == "truncated":
            state.last_stop = "truncated tail (a downloader may still be appending this shard)"
            return 0
        if status == "format":
            state.last_stop = code
            return 1
        state.last_stop = None
    return 0


def _consume_cle1(
    path: Path,
    *,
    skip: int,
    limit: int | None,
    log_id: bytes,
    receipt: Receipt,
    state: _State,
) -> tuple[str, int, int, str]:
    if limit is not None and limit <= 0:
        return "limit", skip, 0, ""
    consumed = 0
    added = 0
    records = iter(iter_cle1_file(path))
    while True:
        if limit is not None and added >= limit:
            return "limit", consumed, added, ""
        try:
            index, leaf, extra = next(records)
        except StopIteration:
            break
        except HarvestFormatError as exc:
            text = str(exc)
            if "truncated" in text:
                return "truncated", consumed, added, text
            return "format", consumed, added, text
        if consumed < skip:
            consumed += 1
            continue
        record = record_from_cle1(index, leaf, extra, log_id=log_id, receipt=receipt)
        state.add(observe_record(record))
        consumed += 1
        added += 1
    return "eof", consumed, added, ""


def _read_tiles(
    entry_dir: Path,
    state: _State,
    *,
    log_id: bytes,
    receipt: Receipt,
    remaining: int | None,
    checkpoint_every: int,
    commit: Callable[[], None],
    note: Callable[[int], None],
    produced_base: int,
) -> int:
    tiles = _tile_paths(entry_dir)
    start = 0
    if state.tile_name is not None:
        names = [path.name for path in tiles]
        if state.tile_name in names:
            start = names.index(state.tile_name)
    produced = produced_base
    for path in tiles[start:]:
        skip = state.tile_consumed if path.name == state.tile_name else 0
        match = _TILE_NAME.fullmatch(path.name)
        tile_index = int(match.group(1)) if match else 0
        status, consumed, added, code = _consume_tile(
            path,
            tile_index=tile_index,
            skip=skip,
            limit=remaining,
            log_id=log_id,
            receipt=receipt,
            state=state,
        )
        state.tile_name = path.name
        state.tile_consumed = max(consumed, skip)
        state.files[path.name] = {"records_consumed": consumed, "status": status}
        produced += added
        note(produced)
        if checkpoint_every > 0 and added and produced % checkpoint_every == 0:
            commit()
        if remaining is not None:
            remaining -= added
        if status == "limit":
            state.last_stop = None
            return 0
        if status in {"truncated", "format"}:
            state.last_stop = code
            return 1 if status == "format" else 0
        state.last_stop = None
    return 0


def _consume_tile(
    path: Path,
    *,
    tile_index: int,
    skip: int,
    limit: int | None,
    log_id: bytes,
    receipt: Receipt,
    state: _State,
) -> tuple[str, int, int, str]:
    if limit is not None and limit <= 0:
        return "limit", skip, 0, ""
    try:
        leaves = parse_data_tile(path.read_bytes())
    except CtspyError as exc:
        return "truncated", skip, 0, f"{path.name}: {exc}"
    added = 0
    consumed = 0
    base = tile_index * FULL_WIDTH
    for offset, leaf in enumerate(leaves):
        if consumed < skip:
            consumed += 1
            continue
        if limit is not None and added >= limit:
            return "limit", consumed, added, ""
        record = record_from_tile_leaf(leaf, log_id=log_id, index=base + offset, receipt=receipt)
        state.add(observe_record(record))
        consumed += 1
        added += 1
    if limit is not None and added >= limit:
        return "limit", consumed, added, ""
    return "eof", consumed, added, ""


def _commit(
    out_dir: Path,
    state: _State,
    context: LogContext,
    *,
    command: str,
    write_pem: bool,
    entries_this_run: int,
) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    pem_info: dict[str, Any] | None = None
    meta_info: dict[str, Any] | None = None
    meta_skipped: str | None = None
    if write_pem and state.unscreenable:
        pem_bytes = _pem_bytes(state)
        sources_bytes = _sources_bytes(state)
        _atomic(out_dir / PEM_NAME, pem_bytes)
        _atomic(out_dir / SOURCES_NAME, sources_bytes)
        pem_info = {
            "name": PEM_NAME,
            "sha256": _sha256(pem_bytes),
            "bytes": len(pem_bytes),
            "distinct_keys": len(state.unscreenable),
            "sources": {
                "name": SOURCES_NAME,
                "sha256": _sha256(sources_bytes),
                "bytes": len(sources_bytes),
            },
        }
        meta_doc, meta_skipped = _meta_document(
            state,
            context,
            command=command,
            pem=pem_bytes,
            sources=sources_bytes,
        )
        meta_info = _write_meta(out_dir, meta_doc) if meta_doc is not None else None
    else:
        _remove(out_dir / PEM_NAME)
        _remove(out_dir / SOURCES_NAME)
        if not state.unscreenable:
            meta_skipped = (
                "no unscreenable keys in the entries read, and no fixed-width records "
                "(curve_id and flags are unset); screenable P-256 and P-384 keys are counted "
                "in key-census.json only"
            )
        elif not write_pem:
            meta_skipped = (
                "PEM fallback disabled; no shard was written for leaf-shard meta to describe"
            )
        _retire_meta(out_dir)
    if _distinct_mismatch(state):
        raise RuntimeError(
            "screenable and unscreenable distinct counts do not sum to the number of SPKIs seen"
        )
    document = _census_document(
        state,
        context,
        command=command,
        entries_this_run=entries_this_run,
        pem_info=pem_info,
        meta_info=meta_info,
        meta_skipped=meta_skipped,
    )
    _atomic(out_dir / CENSUS_NAME, _json_bytes(document))
    _atomic(out_dir / STATE_NAME, _json_bytes(_state_document(state)))


def _census_document(
    state: _State,
    context: LogContext,
    *,
    command: str,
    entries_this_run: int,
    pem_info: dict[str, Any] | None,
    meta_info: dict[str, Any] | None,
    meta_skipped: str | None,
) -> dict[str, Any]:
    return {
        "schema": CENSUS_SCHEMA,
        "written_utc": _utc_now(),
        "slug": context.slug,
        "description": context.description,
        "log_id": None if context.log_id is None else context.log_id.hex(),
        "url": context.url,
        "kind": context.kind,
        "entries_read": state.entries_read,
        "entries_this_run": entries_this_run,
        "unreadable": state.unreadable,
        "leaves_with_key": state.entries_read - state.unreadable,
        "distinct_keys": len(state.seen),
        "ca_certificates": state.ca_certificates,
        "contiguous": state.contiguous,
        "index_start": state.index_start,
        "index_end": state.index_end,
        "by_entry_type": dict(state.by_entry_type),
        "leaves_by_family": dict(state.leaves_by_family),
        "distinct_by_family": dict(state.distinct_by_family),
        "leaves_by_curve_name": dict(state.leaves_by_curve),
        "distinct_by_curve_name": dict(state.distinct_by_curve),
        "leaves_by_rsa_modulus_bits": dict(state.leaves_by_rsa),
        "distinct_by_rsa_modulus_bits": dict(state.distinct_by_rsa),
        "screenable_distinct": dict(state.screenable_distinct),
        "unscreenable_distinct": dict(state.unscreenable_distinct),
        "leaves_unscreenable": dict(state.leaves_unscreenable),
        "compressed_leaves_by_curve": dict(state.compressed_leaves_by_curve),
        "defect_rules": dict(state.defect_rules),
        "record_layout": {
            "emitted": False,
            "curve_id": None,
            "flags": None,
            "source_encoding": None,
            "reason": (
                "curve_id, flags, source encoding and the 48-byte coordinate width are unset "
                "(owner-open). No fixed-width records were written. Counts use asn1core "
                "curve_name strings and RSA modulus bit lengths. unscreenable.pem, when "
                "present, is concatenated SubjectPublicKeyInfo PEM, not certificates."
            ),
        },
        "pem_fallback": pem_info,
        "meta": meta_info,
        "meta_skipped": meta_skipped,
        "stopped": state.last_stop,
        "files": [{"name": name, **info} for name, info in sorted(state.files.items())],
        "head": _head_view(context),
        "limits": list(_LIMITS),
        "tool": {
            "name": "certledger",
            "version": __version__,
            "command": _command_text(command),
            "role": (
                "census of leaf SPKIs; not an emitm fixed-width shard writer. "
                "A leaf-shard meta, when written, describes the PEM fallback only."
            ),
        },
    }


def _meta_document(
    state: _State,
    context: LogContext,
    *,
    command: str,
    pem: bytes,
    sources: bytes,
) -> tuple[dict[str, Any] | None, str | None]:
    if not state.contiguous or state.index_start is None or state.index_end is None:
        return None, "index range is not one contiguous segment, so coverage cannot be checked"
    if state.index_end <= state.index_start:
        return None, "empty index range"
    if context.log_id is None or not context.url:
        return None, "preserve cursor has no log_id or url; a meta has to name the log"
    if context.tree_size is None or context.root_hash_hex is None or context.timestamp_ms is None:
        return None, "preserve cursor has no signed head with tree_size, root hash and timestamp_ms"
    if not context.head_verified:
        return None, "preserve cursor did not record a verified head; the meta will not claim one"
    if state.index_end > context.tree_size:
        return None, (
            f"read ends at {state.index_end}, past the head tree_size {context.tree_size}"
        )
    first, last = context.collected_first, context.collected_last
    if (
        first is None
        or last is None
        or _STAMP.fullmatch(first) is None
        or _STAMP.fullmatch(last) is None
    ):
        return None, "preserve cursor has no collected_at stamps"
    if first > last:
        return None, "preserve cursor started_utc is after updated_utc"
    written = _utc_now()
    if last > written:
        written = last
    counts: dict[str, int] = {}
    for tally in state.unscreenable.values():
        if tally.unscreenable not in _UNSCREENABLE:
            return None, f"unscreenable class {tally.unscreenable!r} is not in the meta schema"
        counts[tally.unscreenable] = counts.get(tally.unscreenable, 0) + 1
    total_leaves = sum(tally.leaves for tally in state.unscreenable.values())
    ca_leaves = sum(tally.ca_leaves for tally in state.unscreenable.values())
    doc: dict[str, Any] = {
        "schema": META_SCHEMA,
        "written_utc": written,
        "supersedes": None,
        "shard": {
            "sha256": _sha256(pem),
            "bytes": len(pem),
            "name": PEM_NAME,
            "format": "pem",
        },
        "sources": {
            "sha256": _sha256(sources),
            "bytes": len(sources),
            "name": SOURCES_NAME,
        },
        "tool": {
            "name": "certledger",
            "version": __version__,
            "command": _command_text(command),
        },
        "collected_at": {"first_utc": first, "last_utc": last},
        "logs": [{"log_id": context.log_id.hex(), "url": context.url}],
        "segments": [
            {
                "log_id": context.log_id.hex(),
                "start": state.index_start,
                "end": state.index_end,
                "head": {
                    "tree_size": context.tree_size,
                    "root_hash": context.root_hash_hex,
                    "timestamp_ms": context.timestamp_ms,
                },
                "complete": False,
            }
        ],
        "window": None,
        "issuer": None,
        "curve_counts": {},
        "unscreenable": counts,
        "total_leaves": total_leaves,
        "distinct_keys": len(state.unscreenable),
        "ca_certificates": ca_leaves,
        "limits": [
            "this meta describes the concatenated SubjectPublicKeyInfo PEM of unscreenable keys, "
            "not a fixed-width records shard; curve_id and flags are unset",
            "the segment is the index range read for the census; leaves in that range whose keys "
            "are P-256 or P-384 uncompressed are counted in key-census.json and are not in this PEM",
            "complete is false: this tool does not claim the stored leaves hashed to the signed root",
            "the head is the one the preserve cursor recorded; this tool did not re-verify it",
            "no weak-key verdict is stored",
            "unlogged issuance is invisible to CT",
            "PEM blocks are SubjectPublicKeyInfo (BEGIN PUBLIC KEY), not certificates",
        ],
    }
    problems = validate(doc)
    if problems:
        return None, "; ".join(problems)
    return doc, None


def _write_meta(out_dir: Path, doc: dict[str, Any]) -> dict[str, Any]:
    path = out_dir / META_NAME
    existing = path.read_bytes() if path.is_file() else None
    if existing is not None:
        try:
            old = json.loads(existing)
        except json.JSONDecodeError:
            old = None
        if isinstance(old, dict) and _same_coverage(old, doc):
            return {"name": META_NAME, "sha256": _sha256(existing), "schema": META_SCHEMA}
        doc = {**doc, "supersedes": _sha256(existing)}
        problems = validate(doc)
        if problems:
            raise RuntimeError(f"superseding meta is not valid: {problems}")
        archive = out_dir / "superseded" / f"{_sha256(existing)}.meta.json"
        if not archive.is_file():
            archive.parent.mkdir(parents=True, exist_ok=True)
            _atomic(archive, existing)
    text = render(doc).encode("ascii")
    _atomic(path, text)
    return {"name": META_NAME, "sha256": _sha256(text), "schema": META_SCHEMA}


def _same_coverage(old: dict[str, Any], new: dict[str, Any]) -> bool:
    keys = (
        "shard",
        "sources",
        "logs",
        "segments",
        "curve_counts",
        "unscreenable",
        "total_leaves",
        "distinct_keys",
        "ca_certificates",
        "window",
        "issuer",
    )
    return all(old.get(key) == new.get(key) for key in keys)


def _retire_meta(out_dir: Path) -> None:
    path = out_dir / META_NAME
    if not path.is_file():
        return
    existing = path.read_bytes()
    archive = out_dir / "superseded" / f"{_sha256(existing)}.meta.json"
    if not archive.is_file():
        archive.parent.mkdir(parents=True, exist_ok=True)
        _atomic(archive, existing)
    path.unlink()


def _pem_bytes(state: _State) -> bytes:
    blocks = [_spki_pem(state.unscreenable[digest].spki) for digest in sorted(state.unscreenable)]
    return b"".join(blocks)


def _spki_pem(spki: bytes) -> bytes:
    text = base64.b64encode(spki).decode("ascii")
    lines = [text[i : i + 64] for i in range(0, len(text), 64)]
    body = "\n".join(lines)
    return f"-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n".encode("ascii")


def _sources_bytes(state: _State) -> bytes:
    lines: list[str] = []
    for digest in sorted(state.unscreenable):
        tally = state.unscreenable[digest]
        row = {
            "ca_leaves": tally.ca_leaves,
            "class": tally.unscreenable,
            "curve_name": tally.curve_name,
            "defect_rules": list(tally.defect_rules),
            "family": tally.family,
            "first_index": tally.first_index,
            "last_index": tally.last_index,
            "leaves": tally.leaves,
            "modulus_bits": tally.modulus_bits,
            "spki_sha256": digest,
        }
        lines.append(json.dumps(row, sort_keys=True, ensure_ascii=True))
    return ("\n".join(lines) + "\n").encode("ascii")


def _head_view(context: LogContext) -> dict[str, Any] | None:
    if context.tree_size is None or context.root_hash_hex is None:
        return None
    return {
        "tree_size": context.tree_size,
        "root_hash": context.root_hash_hex,
        "timestamp_ms": context.timestamp_ms,
        "verified_by_preserve": context.head_verified,
        "reverified_by_census": False,
    }


def _distinct_mismatch(state: _State) -> bool:
    screenable = sum(state.screenable_distinct.values())
    unscreenable = sum(state.unscreenable_distinct.values())
    return screenable + unscreenable != len(state.seen)


def _command_text(command: str) -> str:
    note = (
        "census of preserved leaves via asn1core.keys.key_material(lenient=True); "
        "not fixed-width emitm records (curve_id, flags and source encoding are unset). "
        "Screenable P-256 and P-384 keys are counted in key-census.json only. "
        "This meta, when present, describes the concatenated SubjectPublicKeyInfo PEM of "
        "unscreenable keys (P-521, RSA, compressed, unknown-curve, other)."
    )
    text = command.strip()
    if note in text:
        return text
    return f"{text} | {note}" if text else note


def _state_document(state: _State) -> dict[str, Any]:
    seen = b"".join(sorted(state.seen))
    tallies = []
    for digest in sorted(state.unscreenable):
        tally = state.unscreenable[digest]
        tallies.append(
            {
                "ca_leaves": tally.ca_leaves,
                "curve_name": tally.curve_name,
                "defect_rules": list(tally.defect_rules),
                "family": tally.family,
                "first_index": tally.first_index,
                "last_index": tally.last_index,
                "leaves": tally.leaves,
                "modulus_bits": tally.modulus_bits,
                "spki_b64": base64.b64encode(tally.spki).decode("ascii"),
                "spki_sha256": digest,
                "unscreenable": tally.unscreenable,
            }
        )
    return {
        "schema": STATE_SCHEMA,
        "by_entry_type": state.by_entry_type,
        "ca_certificates": state.ca_certificates,
        "cle1_consumed": state.cle1_consumed,
        "cle1_shard": state.cle1_shard,
        "compressed_leaves_by_curve": state.compressed_leaves_by_curve,
        "contiguous": state.contiguous,
        "defect_rules": state.defect_rules,
        "distinct_by_curve": state.distinct_by_curve,
        "distinct_by_family": state.distinct_by_family,
        "distinct_by_rsa": state.distinct_by_rsa,
        "entries_read": state.entries_read,
        "files": state.files,
        "index_end": state.index_end,
        "index_start": state.index_start,
        "last_stop": state.last_stop,
        "leaves_by_curve": state.leaves_by_curve,
        "leaves_by_family": state.leaves_by_family,
        "leaves_by_rsa": state.leaves_by_rsa,
        "leaves_unscreenable": state.leaves_unscreenable,
        "screenable_distinct": state.screenable_distinct,
        "seen_sha256_b64": base64.b64encode(seen).decode("ascii"),
        "tile_consumed": state.tile_consumed,
        "tile_name": state.tile_name,
        "unreadable": state.unreadable,
        "unscreenable": tallies,
        "unscreenable_distinct": state.unscreenable_distinct,
    }


def _load_state(path: Path) -> _State:
    if not path.is_file():
        return _State()
    raw = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != STATE_SCHEMA:
        raise HarvestFormatError(f"{path}: not a {STATE_SCHEMA} state")
    state = _State(
        entries_read=_need_int(raw, "entries_read"),
        unreadable=_need_int(raw, "unreadable"),
        ca_certificates=_need_int(raw, "ca_certificates"),
        contiguous=raw.get("contiguous") is True,
        index_start=_optional_int(raw.get("index_start")),
        index_end=_optional_int(raw.get("index_end")),
        by_entry_type=_str_int_map(raw.get("by_entry_type")),
        leaves_by_family=_str_int_map(raw.get("leaves_by_family")),
        distinct_by_family=_str_int_map(raw.get("distinct_by_family")),
        leaves_by_curve=_str_int_map(raw.get("leaves_by_curve")),
        distinct_by_curve=_str_int_map(raw.get("distinct_by_curve")),
        leaves_by_rsa=_str_int_map(raw.get("leaves_by_rsa")),
        distinct_by_rsa=_str_int_map(raw.get("distinct_by_rsa")),
        screenable_distinct=_str_int_map(raw.get("screenable_distinct")),
        unscreenable_distinct=_str_int_map(raw.get("unscreenable_distinct")),
        leaves_unscreenable=_str_int_map(raw.get("leaves_unscreenable")),
        compressed_leaves_by_curve=_str_int_map(raw.get("compressed_leaves_by_curve")),
        defect_rules=_str_int_map(raw.get("defect_rules")),
        cle1_shard=_optional_str(raw.get("cle1_shard")),
        cle1_consumed=_need_int(raw, "cle1_consumed"),
        tile_name=_optional_str(raw.get("tile_name")),
        tile_consumed=_need_int(raw, "tile_consumed"),
        last_stop=_optional_str(raw.get("last_stop")),
    )
    files = raw.get("files")
    if isinstance(files, dict):
        state.files = {str(key): value for key, value in files.items() if isinstance(value, dict)}
    blob = raw.get("seen_sha256_b64")
    if not isinstance(blob, str):
        raise HarvestFormatError(f"{path}: seen_sha256_b64 is missing")
    try:
        seen = base64.b64decode(blob, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise HarvestFormatError(f"{path}: seen_sha256_b64 is not base64") from exc
    if len(seen) % 32:
        raise HarvestFormatError(f"{path}: seen hashes are not a multiple of 32 bytes")
    state.seen = {seen[i : i + 32] for i in range(0, len(seen), 32)}
    rows = raw.get("unscreenable")
    if not isinstance(rows, list):
        raise HarvestFormatError(f"{path}: unscreenable tallies are not a list")
    for row in rows:
        if not isinstance(row, dict):
            raise HarvestFormatError(f"{path}: a tally is not an object")
        digest = row.get("spki_sha256")
        spki_b64 = row.get("spki_b64")
        kind = row.get("unscreenable")
        if (
            not isinstance(digest, str)
            or not isinstance(spki_b64, str)
            or not isinstance(kind, str)
        ):
            raise HarvestFormatError(f"{path}: a tally is missing its digest, SPKI or class")
        try:
            spki = base64.b64decode(spki_b64, validate=True)
        except (ValueError, binascii.Error) as exc:
            raise HarvestFormatError(f"{path}: tally SPKI is not base64") from exc
        rules = row.get("defect_rules")
        state.unscreenable[digest] = _Tally(
            spki=spki,
            family=str(row.get("family") or ""),
            curve_name=_optional_str(row.get("curve_name")),
            modulus_bits=_optional_int(row.get("modulus_bits")),
            unscreenable=kind,
            leaves=_need_int(row, "leaves"),
            ca_leaves=_need_int(row, "ca_leaves"),
            first_index=_need_int(row, "first_index"),
            last_index=_need_int(row, "last_index"),
            defect_rules=tuple(item for item in rules if isinstance(item, str))
            if isinstance(rules, list)
            else (),
        )
    return state


def _load_context(entry_dir: Path) -> LogContext:
    slug = entry_dir.name
    cursor = _read_cursor(entry_dir)
    if cursor is None:
        return LogContext(
            slug=slug,
            description=None,
            log_id=None,
            url=None,
            tree_size=None,
            root_hash_hex=None,
            timestamp_ms=None,
            head_verified=False,
            collected_first=None,
            collected_last=None,
            kind="unknown",
        )
    log_id: bytes | None
    try:
        log_id = parse_log_id(cursor.get("log_id"))
    except HarvestFormatError:
        log_id = None
    schema = cursor.get("schema")
    if schema == TILE_CURSOR_SCHEMA:
        checkpoint = _as_dict(cursor.get("checkpoint")) or {}
        verified = (
            cursor.get("checkpoint_verified") is True
            or checkpoint.get("checkpoint_verified") is True
        )
        return LogContext(
            slug=slug,
            description=_optional_str(cursor.get("description")),
            log_id=log_id,
            url=_optional_str(cursor.get("monitoring_url")),
            tree_size=_optional_int(checkpoint.get("tree_size")),
            root_hash_hex=_b64_32(checkpoint.get("sha256_root_hash")),
            timestamp_ms=_optional_int(checkpoint.get("timestamp_ms")),
            head_verified=verified,
            collected_first=_stamp(cursor.get("started_utc")),
            collected_last=_stamp(cursor.get("updated_utc"))
            or _stamp(checkpoint.get("fetched_utc")),
            kind="tiles",
        )
    head = _as_dict(cursor.get("head")) or {}
    verified = head.get("signature_verified") is True
    return LogContext(
        slug=slug,
        description=_optional_str(cursor.get("description")),
        log_id=log_id,
        url=_optional_str(cursor.get("origin")),
        tree_size=_optional_int(head.get("tree_size")),
        root_hash_hex=_b64_32(head.get("sha256_root_hash")),
        timestamp_ms=_optional_int(head.get("timestamp")),
        head_verified=verified,
        collected_first=_stamp(cursor.get("started_utc")),
        collected_last=_stamp(cursor.get("updated_utc")),
        kind="cle1" if schema == CURSOR_SCHEMA else "unknown",
    )


def _read_cursor(entry_dir: Path) -> dict[str, Any] | None:
    path = entry_dir / "cursor.json"
    if not path.is_file():
        return None
    try:
        return load_cursor(entry_dir)
    except HarvestFormatError:
        pass
    except FileNotFoundError:
        return None
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError, UnicodeError):
        return None
    if isinstance(payload, dict) and payload.get("schema") == TILE_CURSOR_SCHEMA:
        return payload
    return None


def _shard_paths(entry_dir: Path) -> list[Path]:
    paths = [
        path
        for path in entry_dir.glob("shard-*.cle1")
        if path.is_file() and _SHARD_NAME.fullmatch(path.name)
    ]

    def key(path: Path) -> tuple[int, str]:
        match = _SHARD_NAME.fullmatch(path.name)
        return (int(match.group(1)) if match else 10**18, path.name)

    paths.sort(key=key)
    return paths


def _tile_paths(entry_dir: Path) -> list[Path]:
    tiles = entry_dir / "tiles"
    if not tiles.is_dir():
        return []
    paths = [path for path in tiles.glob("tile-data-*.bin") if path.is_file()]

    def key(path: Path) -> tuple[int, str]:
        match = _TILE_NAME.fullmatch(path.name)
        return (int(match.group(1)) if match else 10**18, path.name)

    paths.sort(key=key)
    return paths


def _has_shards(entry_dir: Path) -> bool:
    return any(entry_dir.glob("shard-*.cle1"))


def _has_tiles(entry_dir: Path) -> bool:
    tiles = entry_dir / "tiles"
    return tiles.is_dir() and any(tiles.glob("tile-data-*.bin"))


def _section(lines: list[str], title: str, value: object) -> None:
    lines.append(f"  {title}:")
    if not isinstance(value, dict) or not value:
        lines.append("    (none)")
        return
    rows = [(str(name), count) for name, count in value.items() if isinstance(count, int)]
    rows.sort(key=lambda item: (-item[1], item[0]))
    for name, count in rows:
        lines.append(f"    {name}: {count}")


def _json_bytes(doc: dict[str, Any]) -> bytes:
    return (json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n").encode("ascii")


def _atomic(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_bytes(data)
    tmp.replace(path)


def _remove(path: Path) -> None:
    if path.is_file():
        path.unlink()


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _as_dict(value: object) -> dict[str, Any] | None:
    if isinstance(value, dict):
        return value
    return None


def _optional_str(value: object) -> str | None:
    if isinstance(value, str) and value.strip():
        return value
    return None


def _optional_int(value: object) -> int | None:
    if isinstance(value, int) and not isinstance(value, bool) and value >= 0:
        return value
    return None


def _need_int(doc: dict[str, Any], key: str) -> int:
    value = _optional_int(doc.get(key))
    if value is None:
        raise HarvestFormatError(f"state field {key} is not a non-negative integer")
    return value


def _str_int_map(value: object) -> dict[str, int]:
    if not isinstance(value, dict):
        return {}
    out: dict[str, int] = {}
    for key, count in value.items():
        if (
            isinstance(key, str)
            and isinstance(count, int)
            and not isinstance(count, bool)
            and count >= 0
        ):
            out[key] = count
    return out


def _stamp(value: object) -> str | None:
    if isinstance(value, str) and _STAMP.fullmatch(value):
        return value
    return None


def _b64_32(value: object) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.b64decode(padded, validate=True)
    except (ValueError, binascii.Error):
        return None
    if len(raw) != 32:
        return None
    return raw.hex()
