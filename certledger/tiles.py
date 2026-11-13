"""Static-CT data tiles into entry records (`cl.static-tiles`).

A static-CT log (C2SP static-ct-api, read by `ctspy.tiles` at commit `09f3e519fe79bcbdccadcf821182e3b488a14d71`)
serves its entries as data tiles of `TileLeaf` structures instead of `get-entries` pairs. This module turns one
parsed leaf into the same `EntryRecord` the RFC 6962 path produces, so the store, the dedupe and everything
above them do not care which API an entry came from.

What is kept, and what is not the same as in the RFC 6962 reading:

- `EntryRecord.leaf` is the **Merkle tree leaf**, `0x00 0x00` followed by the `TimestampedEntry` bytes exactly as
  the tile held them, so `leaf_sha256` is the hash the log's level-0 tile holds for the entry and the record is
  checkable against it. Nothing is re-encoded.
- `identity` is the SHA-256 of the `TBSCertificate` of the leaf, as for any other entry; a tile and a
  `get-entries` response of the same log give the same identity for the same certificate.
- A tile names the chain by the SHA-256 **fingerprints** of the issuer certificates, which the log serves
  separately at `issuer/<fingerprint>`; the certificates are not in the tile. `chain_fingerprints` keeps them and
  `chain_count` their number. `issuer` for an x509 entry stays `None` (it is an SPKI hash, and a certificate
  fingerprint is a different digest), and a precert entry's `issuer` is the leaf's authenticated issuer key hash.
- The submitted precertificate (`pre_certificate`) is the unsigned half, as in RFC 6962: it is returned as
  `certificate` with `certificate_authenticated` False.

Whether the tile's hashes tie to a checkpoint is `ctspy.tiles`' and the caller's, not decided here.
"""

from __future__ import annotations

import dataclasses

from ctspy.tiles import TileLeaf

from .entries import EntryRecord
from .receipt import Receipt

__all__ = ["record_from_tile_leaf"]


def _uint24(n: int) -> bytes:
    return n.to_bytes(3, "big")


def record_from_tile_leaf(
    leaf: TileLeaf, *, log_id: bytes, index: int, receipt: Receipt
) -> EntryRecord:
    """The `EntryRecord` of one static-CT data tile entry; ``index`` is its position in the log.

    The record is built through :meth:`EntryRecord.from_bytes` over the leaf's own bytes, with an `extra_data`
    synthesised in the RFC 6962 shape from what the tile holds (the precertificate for a precert entry, an empty
    chain vector for an x509 entry), so there is one reading of a certificate in this package, not two.
    """
    if leaf.pre_certificate is None:
        extra_data = _uint24(0)
    else:
        extra_data = _uint24(len(leaf.pre_certificate)) + leaf.pre_certificate
    record = EntryRecord.from_bytes(
        log_id=log_id,
        index=index,
        leaf_input=leaf.merkle_tree_leaf,
        extra_data=extra_data,
        receipt=receipt,
    )
    return dataclasses.replace(
        record, chain_count=len(leaf.chain), chain_fingerprints=tuple(leaf.chain)
    )
