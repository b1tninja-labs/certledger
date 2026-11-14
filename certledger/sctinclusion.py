"""`cl.sct-inclusion`: an embedded SCT's leaf, proved into a tree head this store accepted.

An SCT is a promise. RFC9162§4¶3: "Upon producing an SCT, the log MUST fulfill this promise" by appending the
entry within the Maximum Merge Delay. Checking that the promise was kept means rebuilding the leaf the SCT
stands for and proving it into a signed tree: RFC9162§8.1.5¶1, a client holding an inclusion proof and an STH
"SHOULD proceed to verify the inclusion proof to the provided STH", and RFC9162§8.3¶7, a client "can audit by
verifying an SCT against any STH dated after the SCT timestamp + the Maximum Merge Delay". RFC9162§6.4¶2 is why
the proof may arrive from the server rather than the log; either way it is injected here, because fetching it
is network work this package does not do.

**The leaf.** For an SCT embedded in a final certificate the signed entry is a `PreCert` (RFC6962§3.2¶10,
¶15), rebuilt by `precertlink.reconstruct` (RFC6962§3.2¶9: the final TBS with the SCT extension deleted, and
the final issuer's key hash). The v1 `MerkleTreeLeaf` is then that entry with the SCT's own timestamp and
extensions (RFC6962§3.4¶8-10: "timestamp", "signed_entry" and "extensions" are those of the corresponding
SCT), hashed by `ctspy.merkle.leaf_hash` (RFC6962§3.4¶11).

**The head.** Only a head in a `HeadStore` - signature checked against the pinned key and monotonic - is a
target, through `HeadStore.verify_inclusion`. The SCT's `log_id` selects the head, which also binds the SCT to
the log whose head it is. A path checked against a root the server merely asserted would prove nothing.

**The outcomes**, and the one this module never gives:

- `PROVEN`: the path verifies against the accepted head. A leaf merged earlier than the MMD allows is still
  proven.
- `NOT_INCLUDED`: the path offered does not verify, and the head is late enough that the leaf was due in it
  (head timestamp at or after SCT timestamp + MMD). This is a statement about the offered path, the evidence a
  broken promise would leave, and it is not a claim that the entry is absent from the log.
- `HEAD_TOO_OLD`: the path fails and the head predates SCT timestamp + MMD, so the log was not yet obliged to
  include the entry; RFC9162§8.1.5¶2 says fetch a newer STH and prove consistency.
- `UNKNOWN`: no accepted head for the log, no path or index, an SCT that is not embedded in the certificate, a
  certificate that cannot be reconstructed, or a failing path with no MMD to judge it by.

The SCT's signature is not checked here (`sctverify` does that); a proven leaf is the log's commitment
regardless, because the leaf hash covers the same fields the SCT signs.
"""

from __future__ import annotations

import enum
from collections.abc import Sequence
from dataclasses import dataclass

from ctspy import certscan
from ctspy import sct as ctsct
from ctspy.entry import MerkleTreeLeaf, PrecertEntry, TimestampedEntry
from ctspy.errors import CtspyError

from .heads import HeadRecord, HeadStore, UnacceptedHead, UnknownHead
from .precertlink import reconstruct

__all__ = [
    "InclusionOutcome",
    "SctInclusion",
    "embedded_scts",
    "precert_leaf",
    "prove_embedded_sct",
]


class InclusionOutcome(enum.StrEnum):
    PROVEN = "proven"
    NOT_INCLUDED = "not-included"
    HEAD_TOO_OLD = "head-too-old"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class SctInclusion:
    """What became of one embedded SCT's inclusion check, and the head it was checked against, if any."""

    outcome: InclusionOutcome
    log_id: bytes
    sct_timestamp: int
    leaf_hash: bytes | None
    leaf_index: int | None
    head_tree_size: int | None
    head_timestamp: int | None
    reason: str


def embedded_scts(final_der: bytes) -> tuple[ctsct.SignedCertificateTimestamp, ...]:
    """The v1 SCTs embedded in a certificate (RFC6962§3.3), empty when it has no SCT extension.

    Raises `CtspyError` for a certificate or list that cannot be read: "no SCTs" and "unreadable" differ.
    """
    payload = certscan.embedded_sct_list(final_der)
    return () if payload is None else ctsct.parse_list(payload)


def precert_leaf(
    sct: ctsct.SignedCertificateTimestamp, final_der: bytes, issuer_der: bytes
) -> MerkleTreeLeaf | str:
    """The v1 `MerkleTreeLeaf` an embedded SCT stands for (RFC6962§3.4¶4-10), or why it cannot be built."""
    rebuilt = reconstruct(final_der, issuer_der)
    if rebuilt.reason is not None or rebuilt.tbs_certificate is None:
        return rebuilt.reason or "the precert TBS could not be rebuilt"
    if rebuilt.issuer_key_hash is None:
        return "the issuer key hash could not be computed"
    entry = TimestampedEntry(
        timestamp=sct.timestamp,
        entry=PrecertEntry(rebuilt.issuer_key_hash, rebuilt.tbs_certificate),
        extensions=sct.extensions,
    )
    # version v1(0), leaf_type timestamped_entry(0), RFC6962§3.4¶5-7.
    return MerkleTreeLeaf.parse(b"\x00\x00" + entry.transcript())


def prove_embedded_sct(
    sct: ctsct.SignedCertificateTimestamp,
    final_der: bytes,
    issuer_der: bytes,
    store: HeadStore,
    *,
    leaf_index: int | None,
    audit_path: Sequence[bytes] | None,
    tree_size: int | None = None,
    mmd_ms: int | None = None,
) -> SctInclusion:
    """Prove `sct`'s leaf into the head `store` accepted for the SCT's log; never raises for bad evidence.

    `tree_size` selects an earlier accepted head (default: the current one). `mmd_ms` is the log's Maximum
    Merge Delay in milliseconds (RFC9162§4.1¶2), a log parameter the caller supplies.
    """

    def result(
        outcome: InclusionOutcome,
        reason: str,
        leaf_hash: bytes | None = None,
        head: HeadRecord | None = None,
    ) -> SctInclusion:
        return SctInclusion(
            outcome=outcome,
            log_id=sct.log_id,
            sct_timestamp=sct.timestamp,
            leaf_hash=leaf_hash,
            leaf_index=leaf_index,
            head_tree_size=None if head is None else head.tree_size,
            head_timestamp=None if head is None else head.timestamp,
            reason=reason,
        )

    try:
        embedded = embedded_scts(final_der)
    except CtspyError as failure:
        return result(
            InclusionOutcome.UNKNOWN, f"the certificate's SCT list is unreadable: {failure}"
        )
    if sct not in embedded:
        return result(
            InclusionOutcome.UNKNOWN,
            "this SCT is not embedded in the certificate, so its leaf is not this certificate's precert",
        )
    leaf = precert_leaf(sct, final_der, issuer_der)
    if isinstance(leaf, str):
        return result(InclusionOutcome.UNKNOWN, leaf)
    leaf_hash = leaf.leaf_hash()

    head = _head(store, sct.log_id, tree_size)
    if head is None:
        return result(
            InclusionOutcome.UNKNOWN, "no accepted head for this log at that size", leaf_hash
        )
    if leaf_index is None or audit_path is None:
        return result(InclusionOutcome.UNKNOWN, "no inclusion proof offered", leaf_hash, head)

    try:
        included = store.verify_inclusion(
            sct.log_id, leaf_hash, leaf_index, tuple(audit_path), tree_size=head.tree_size
        )
    except (CtspyError, UnknownHead, UnacceptedHead) as failure:
        included, why = False, f"the proof could not be applied: {failure}"
    else:
        why = "the audit path does not lead to the accepted root"
    if included:
        return result(
            InclusionOutcome.PROVEN,
            f"leaf {leaf_index} is in the accepted head of size {head.tree_size} (RFC9162§8.1.5¶1)",
            leaf_hash,
            head,
        )
    if mmd_ms is None:
        return result(
            InclusionOutcome.UNKNOWN,
            f"{why}; with no MMD given it cannot be said whether the head was due to include the leaf",
            leaf_hash,
            head,
        )
    if sct.timestamp + mmd_ms > head.timestamp:
        return result(
            InclusionOutcome.HEAD_TOO_OLD,
            f"{why}, but the head ({head.timestamp}) predates SCT timestamp + MMD "
            f"({sct.timestamp + mmd_ms}); a newer head is needed (RFC9162§8.1.5¶2, §8.3¶7)",
            leaf_hash,
            head,
        )
    return result(
        InclusionOutcome.NOT_INCLUDED,
        f"{why}, and the head is dated after SCT timestamp + MMD (RFC9162§8.3¶7); "
        "a finding about the offered path, not an absence claim",
        leaf_hash,
        head,
    )


def _head(store: HeadStore, log_id: bytes, tree_size: int | None) -> HeadRecord | None:
    try:
        current = store.current(log_id)
    except UnknownHead:
        return None
    if tree_size is None or tree_size == current.tree_size:
        return current
    for record in reversed(store.history(log_id)):
        if record.tree_size == tree_size:
            return record
    return None
