"""`cl.mmd-audit`: was an SCT's promise kept within the Maximum Merge Delay, with the evidence if it was not.

RFC9162§8.3¶3 lists the MMD first among the four properties an audit should check, and RFC9162§8.3¶7 says how a
TLS client checks it: "by verifying an SCT against any STH dated after the SCT timestamp + the Maximum Merge
Delay by requesting a Merkle inclusion proof" (RFC6962§5.4¶3 says the same of an auditor for v1). RFC9162§11.3¶2
names the failure: "Violation of the MMD contract is detected by log clients requesting a Merkle inclusion proof
(Section 5.4) for each observed SCT". RFC9162§8.3¶5: when an audit fails, "the auditor is in possession of signed
proof of the log's misbehavior" - so a violation here keeps that proof rather than a sentence about it.

This module composes, and decides nothing the pieces it calls already decide:

- `sctverify.verify_embedded` - is the SCT genuine under the key pinned for the log it names (I2);
- `logparams.LogParameters.mmd` - the MMD the log declared, never a default;
- `sctinclusion.prove_embedded_sct` - the leaf rebuilt from the stored certificate octets (I3) and proved into a
  head the `HeadStore` accepted;
- the `HeadStore` itself, whose heads were signature-checked and kept monotonic on the way in.

**The outcomes.**

- `INCORPORATED`: the leaf is proved into an accepted head.
- `VIOLATION`: a genuine SCT, an accepted signed head whose timestamp is at or after SCT timestamp + MMD and whose
  tree covers the offered leaf index, and an offered inclusion proof that fails against that head. The evidence
  is kept whole (`MmdEvidence`): the stored certificate and issuer octets the SCT came in, the head (with the
  receipt of the fetch that produced it), the proof attempt (with its own receipt) and the inclusion result.
- `PENDING`: the head the proof was tried against predates SCT timestamp + MMD, so nothing was owed yet
  (RFC9162§8.1.5¶2: fetch a newer STH).
- `NOT_GENUINE`: the SCT's signature is refuted under the pinned key. A forged SCT is no promise of the log's, so
  it never produces a `VIOLATION`, whatever its leaf does.
- `UNKNOWN`: an unpinned log or an undecided SCT, no MMD recorded, no accepted head, no proof offered against a
  head that was due, a proof index outside the head's tree, or a leaf that cannot be rebuilt.

**What a VIOLATION does not say.** It says the log's signed head was due to contain the leaf and the proof
offered for it does not verify; it is not a claim that the entry is absent from the log (I5), which only a
complete walk or corroborated paths support. `auditfeed.signed_findings` turns it into a `PathOutcome.incident`,
and `states.assess` freezes the log as DIVERGENT until a named human decides.
"""

from __future__ import annotations

import datetime
from dataclasses import dataclass
from enum import StrEnum

from ctspy import sct as ctsct
from ctspy.errors import CtspyError

from .heads import HeadRecord, HeadStore
from .keys import KeyRing
from .logparams import LogParameters
from .receipt import Receipt
from .sctinclusion import InclusionOutcome, SctInclusion, embedded_scts, prove_embedded_sct
from .sctverify import REFUTED, VERIFIED, SctVerdict, verify_embedded

__all__ = ["MmdAudit", "MmdEvidence", "MmdOutcome", "ProofAttempt", "audit_mmd"]


class MmdOutcome(StrEnum):
    INCORPORATED = "INCORPORATED"
    VIOLATION = "VIOLATION"
    PENDING = "PENDING"
    NOT_GENUINE = "NOT_GENUINE"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class ProofAttempt:
    """An inclusion proof offered for the SCT's leaf (RFC9162§5.4 / RFC6962§4.5), and the fetch that brought it.

    `tree_size` selects an earlier accepted head; None means the store's current head. The receipt is required:
    an audit path with no record of where it came from is not publishable data (I6).
    """

    leaf_index: int
    audit_path: tuple[bytes, ...]
    receipt: Receipt
    tree_size: int | None = None


@dataclass(frozen=True, slots=True)
class MmdEvidence:
    """The signed proof of an MMD violation (RFC9162§8.3¶5), kept as the objects a third party can recheck.

    `final_der` and `issuer_der` are the stored octets the SCT arrived in and was verified over (I3);
    `sct_position` is its index in the certificate's SCT list. `head` carries the receipt of the STH fetch.
    """

    sct: ctsct.SignedCertificateTimestamp
    sct_position: int
    final_der: bytes
    issuer_der: bytes
    sct_verdict: SctVerdict
    head: HeadRecord
    attempt: ProofAttempt
    inclusion: SctInclusion
    mmd: datetime.timedelta

    def summary(self) -> str:
        due = self.sct.timestamp + _ms(self.mmd)
        return (
            f"SCT from log {self.sct.log_id.hex()[:16]} at {self.sct.timestamp} was due by {due}; "
            f"accepted head {self.head.tree_size} signed at {self.head.timestamp} does not verify the "
            f"offered proof for leaf {self.attempt.leaf_index} (RFC9162§8.3¶7, §11.3¶2)"
        )


@dataclass(frozen=True, slots=True)
class MmdAudit:
    outcome: MmdOutcome
    log_id: bytes
    sct_timestamp: int
    reason: str
    sct_verdict: SctVerdict | None = None
    inclusion: SctInclusion | None = None
    evidence: MmdEvidence | None = None


def audit_mmd(
    sct: ctsct.SignedCertificateTimestamp,
    final_der: bytes,
    issuer_der: bytes,
    ring: KeyRing,
    params: LogParameters,
    store: HeadStore,
    attempt: ProofAttempt | None,
) -> MmdAudit:
    """Audit one embedded SCT's merge promise. Never raises for bad evidence: findings are data."""

    def result(
        outcome: MmdOutcome,
        reason: str,
        verdict: SctVerdict | None = None,
        inclusion: SctInclusion | None = None,
        evidence: MmdEvidence | None = None,
    ) -> MmdAudit:
        return MmdAudit(outcome, sct.log_id, sct.timestamp, reason, verdict, inclusion, evidence)

    try:
        listed = embedded_scts(final_der)
    except CtspyError as failure:
        return result(MmdOutcome.UNKNOWN, f"the certificate's SCT list is unreadable: {failure}")
    if sct not in listed:
        return result(MmdOutcome.UNKNOWN, "this SCT is not embedded in the certificate given")
    position = listed.index(sct)

    report = verify_embedded((final_der, issuer_der), ring)
    if not report.readable or len(report.scts) != len(listed):
        return result(MmdOutcome.UNKNOWN, f"the SCTs could not be judged: {report.detail}")
    verdict = report.scts[position]
    if verdict.verdict == REFUTED:
        return result(
            MmdOutcome.NOT_GENUINE,
            f"the SCT is not the log's ({verdict.reason}); a forged SCT is no promise to audit",
            verdict,
        )
    if verdict.verdict != VERIFIED:
        return result(MmdOutcome.UNKNOWN, f"the SCT is undecided: {verdict.reason}", verdict)

    if params.log_id != sct.log_id:
        return result(MmdOutcome.UNKNOWN, "the parameters given are for another log", verdict)
    if params.mmd is None:
        return result(
            MmdOutcome.UNKNOWN,
            f"{params.origin}: no MMD recorded, so no deadline to audit",
            verdict,
        )
    mmd_ms = _ms(params.mmd)
    due = sct.timestamp + mmd_ms

    inclusion = prove_embedded_sct(
        sct,
        final_der,
        issuer_der,
        store,
        leaf_index=None if attempt is None else attempt.leaf_index,
        audit_path=None if attempt is None else attempt.audit_path,
        tree_size=None if attempt is None else attempt.tree_size,
        mmd_ms=mmd_ms,
    )
    if inclusion.outcome is InclusionOutcome.PROVEN:
        return result(MmdOutcome.INCORPORATED, inclusion.reason, verdict, inclusion)
    head_timestamp = inclusion.head_timestamp
    if head_timestamp is None:
        return result(MmdOutcome.UNKNOWN, inclusion.reason, verdict, inclusion)
    if head_timestamp < due:
        return result(
            MmdOutcome.PENDING,
            f"the head ({head_timestamp}) is still inside the MMD window, due {due}; "
            "a newer head is needed (RFC9162§8.1.5¶2)",
            verdict,
            inclusion,
        )
    if attempt is None or inclusion.outcome is not InclusionOutcome.NOT_INCLUDED:
        return result(MmdOutcome.UNKNOWN, inclusion.reason, verdict, inclusion)
    head = _head(store, sct.log_id, inclusion)
    if head is None:
        return result(
            MmdOutcome.UNKNOWN, "the head the proof was tried against is not on record", verdict
        )
    if not 0 <= attempt.leaf_index < head.tree_size:
        return result(
            MmdOutcome.UNKNOWN,
            f"leaf index {attempt.leaf_index} is outside the head's tree of size {head.tree_size}, "
            "so the failed proof says nothing about that head",
            verdict,
            inclusion,
        )
    evidence = MmdEvidence(
        sct=sct,
        sct_position=position,
        final_der=final_der,
        issuer_der=issuer_der,
        sct_verdict=verdict,
        head=head,
        attempt=attempt,
        inclusion=inclusion,
        mmd=params.mmd,
    )
    return result(MmdOutcome.VIOLATION, evidence.summary(), verdict, inclusion, evidence)


def _ms(delta: datetime.timedelta) -> int:
    return delta // datetime.timedelta(milliseconds=1)


def _head(store: HeadStore, log_id: bytes, inclusion: SctInclusion) -> HeadRecord | None:
    for record in reversed(store.history(log_id)):
        if (record.tree_size, record.timestamp) == (
            inclusion.head_tree_size,
            inclusion.head_timestamp,
        ):
            return record
    return None
