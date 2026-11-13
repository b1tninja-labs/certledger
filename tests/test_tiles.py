"""`cl.static-tiles`: a static-CT data tile entry is stored with the bytes the tile held.

The certificates are REAL: each tile leaf is assembled from a captured production `get-entries` pair in
`tests/fixtures/entry-corpus.json` (Cloudflare's Nimbus2027, proved consistent with a signed head). The
*tile wrapping* is not real, because no static-CT tile of a production log is checked in: the
`TimestampedEntry` is the corpus leaf's own bytes, the precertificate and the issuer fingerprints come from the
same pair's `extra_data`, and the framing is static-ct-api's `TileLeaf`. So what is pinned is that one
certificate reads the same through both APIs, not that a log's tile looks like this one.
"""

from __future__ import annotations

import base64
import hashlib
import json
import pathlib
from typing import Any

from _support import a_receipt
from ctspy import entry as ctentry
from ctspy import merkle, tiles

from certledger import EntryRecord, EntryStore, record_from_tile_leaf

CORPUS = json.loads(
    (pathlib.Path(__file__).parent / "fixtures" / "entry-corpus.json").read_text("utf-8")
)
LOG = CORPUS["logs"][0]
LOG_ID = bytes.fromhex(LOG["head"]["log_id"])


def _vector(data: bytes, at: int) -> list[bytes]:
    total = int.from_bytes(data[at : at + 3], "big")
    out, cursor = [], at + 3
    while cursor < at + 3 + total:
        n = int.from_bytes(data[cursor : cursor + 3], "big")
        out.append(data[cursor + 3 : cursor + 3 + n])
        cursor += 3 + n
    return out


def tile_leaf_bytes(entry: dict[str, Any]) -> tuple[bytes, EntryRecord]:
    """The TileLeaf for a corpus entry, and the record `from_bytes` makes of the same entry."""
    leaf_input = base64.b64decode(entry["leaf_input"])
    extra = base64.b64decode(entry["extra_data"])
    parsed = ctentry.MerkleTreeLeaf.parse(leaf_input)
    reference = EntryRecord.from_bytes(
        log_id=LOG_ID,
        index=entry["index"],
        leaf_input=leaf_input,
        extra_data=extra,
        receipt=a_receipt(),
    )
    body = leaf_input[2:]  # TimestampedEntry: the leaf without version and leaf_type
    if isinstance(parsed.entry.entry, ctentry.PrecertEntry):
        pre_length = int.from_bytes(extra[:3], "big")
        pre_certificate = extra[3 : 3 + pre_length]
        chain = _vector(extra, 3 + pre_length)
        body += extra[:3] + pre_certificate
    else:
        chain = _vector(extra, 0)
    fingerprints = b"".join(hashlib.sha256(c).digest() for c in chain)
    return body + len(fingerprints).to_bytes(2, "big") + fingerprints, reference


def _both_kinds() -> list[dict[str, Any]]:
    wanted: dict[str, dict[str, Any]] = {}
    for entry in LOG["entries"]:
        kind = ctentry.MerkleTreeLeaf.parse(base64.b64decode(entry["leaf_input"])).entry.entry
        wanted.setdefault(type(kind).__name__, entry)
    assert set(wanted) == {"X509Entry", "PrecertEntry"}, "the corpus lost one entry kind"
    return list(wanted.values())


def test_a_tile_leaf_is_stored_with_its_original_bytes() -> None:
    for entry in _both_kinds():
        data, reference = tile_leaf_bytes(entry)
        (leaf,) = tiles.parse_data_tile(data)
        record = record_from_tile_leaf(
            leaf, log_id=LOG_ID, index=entry["index"], receipt=a_receipt()
        )
        # the stored leaf is the Merkle tree leaf, byte for byte, and hashes as the level-0 tile would hold it
        assert record.leaf == base64.b64decode(entry["leaf_input"])
        assert record.leaf == leaf.merkle_tree_leaf
        assert record.leaf_sha256 == merkle.leaf_hash(record.leaf) == leaf.leaf_hash()
        assert tiles.verify_data_tile(data, leaf.leaf_hash())[0] == leaf
        # one certificate, one reading: the same identity and facts as through get-entries
        assert record.identity == reference.identity
        assert record.entry_type == reference.entry_type
        assert record.subject_spki_sha256 == reference.subject_spki_sha256
        assert (record.ca, record.der_strict, record.has_sct_extension) == (
            reference.ca,
            reference.der_strict,
            reference.has_sct_extension,
        )
        assert record.issuer_authenticated == reference.issuer_authenticated
        # what a tile names instead of a chain: fingerprints of the issuers, kept and counted
        assert record.chain_count == len(leaf.chain) == len(record.chain_fingerprints)
        assert record.chain_fingerprints == leaf.chain
        assert reference.chain_fingerprints == ()


def test_a_tile_entry_goes_into_the_store_beside_its_get_entries_twin() -> None:
    """Same log, same certificate, two APIs: the dedupe counts one certificate."""
    (x509, _precert) = _both_kinds()
    data, reference = tile_leaf_bytes(x509)
    (leaf,) = tiles.parse_data_tile(data)
    store = EntryStore()
    store.add(reference)
    store.add(record_from_tile_leaf(leaf, log_id=LOG_ID, index=x509["index"], receipt=a_receipt()))
    stats = store.stats()
    assert stats.entries == 1  # the same index of the same log with the same leaf is one entry
    assert stats.identities == 1


def test_a_precert_tile_entry_carries_the_precertificate_unauthenticated() -> None:
    precert = next(
        e
        for e in _both_kinds()
        if ctentry.MerkleTreeLeaf.parse(base64.b64decode(e["leaf_input"])).entry.entry.entry_type
        == ctentry.V1_PRECERT_ENTRY
    )
    data, reference = tile_leaf_bytes(precert)
    (leaf,) = tiles.parse_data_tile(data)
    record = record_from_tile_leaf(leaf, log_id=LOG_ID, index=0, receipt=a_receipt())
    assert leaf.pre_certificate is not None
    assert record.certificate == leaf.pre_certificate
    assert record.certificate_authenticated is False
    assert (
        record.issuer == reference.issuer
    )  # the leaf's issuer key hash, which the tree commits to
    assert record.issuer_authenticated is True
