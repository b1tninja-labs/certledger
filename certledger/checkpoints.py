"""Our own transparency log: signed checkpoints of what certledger has published, and a mirror diff.

Trust model I9: "Our own published checkpoints are mirrored externally, so a third party can prove we
edited history." Roadmap row `cl.self-transparency`.

**What "our own tree" is.** The TRUST-MODEL text does not say what the tree holds, so this module
builds the smallest sound reading and nothing larger: an append-only RFC 9162 Merkle tree whose leaves
are the items certledger itself *published* - an artifact, an anomaly finding, an absence claim
(PLAN.md "Public surface": `/anomalies` and the object endpoints). A leaf is `kind || 0x0a || body`,
hashed per RFC 9162 section 2.1.1 by `ctspy.merkle`. It does not hold observations that were never
published, receipts, or the logs' own entries. Whether it should is an owner decision; widening it
later only appends leaves of a new kind.

**What is code here and what is not.** Built as code with injected inputs: the tree and its inclusion
and consistency proofs; a checkpoint signed by a caller-supplied signer (no key is ever stored in the
repository); a store of our own accepted checkpoints with the `heads.py` discipline; and the mirror
comparison. Nothing is served, published or fetched. "Somewhere to publish" and an independent mirror
operator are infrastructure and the owner's; a mirror is a second `OwnCheckpointStore` or a callable
that returns the mirror's bytes.

**Specification.** The tree and proofs are RFC 9162 section 2.1.1 (leaf and node hashes), 2.1.3
(inclusion) and 2.1.4 (consistency), through `ctspy.merkle`. The checkpoint is a C2SP tlog-checkpoint
in a C2SP signed note, signed with the type 0x01 Ed25519 signature. C2SP is not in primarysource; the
format is taken from `ctspy.checkpoint` (its docstrings cite `c2sp:signed-note@09f3e51` and
`c2sp:tlog-checkpoint@09f3e51`) and its code is what reads every note here.

**Decisions worth stating.**

- A smaller checkpoint than the last accepted is an incident (`TreeShrank`); same size with another
  root is `HeadDivergence`; growth needs a verified consistency proof. These are `heads.py`'s
  exceptions, because it is the same rule pointed at a different tree.
- A *lagging mirror is not an alarm*: a mirror copy that is older and provably a prefix of ours is
  `MIRROR_LAGS`. Without a proof it is `UNPROVEN`, never `MIRROR_LAGS` and never `AGREE`.
- A mirror that is *ahead* of our local record means our local record was rolled back or wiped
  (`OURS_BEHIND`), the case I9 exists for. A split view (same size, different root, or an
  inconsistent pair) is `SPLIT_VIEW`, and the finding keeps both signed checkpoints as proof.
- Findings are data. An unverifiable mirror copy is a `MIRROR_UNVERIFIED` finding; our own
  checkpoint failing to verify is a programming or key error and raises `CheckpointRefused`.
"""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from enum import Enum

from ctspy import checkpoint as c2sp
from ctspy import merkle
from ctspy.errors import VerificationError

from .errors import CertLedgerError
from .heads import BadConsistencyProof, HeadDivergence, MissingConsistencyProof, TreeShrank

__all__ = [
    "PUBLISHED_KINDS",
    "CheckpointRecord",
    "CheckpointRefused",
    "MirrorComparison",
    "MirrorVerdict",
    "OwnCheckpointStore",
    "OwnLog",
    "Signer",
    "compare_with_mirror",
    "sign_checkpoint",
    "signer_verifier",
]

PUBLISHED_KINDS = frozenset({"artifact", "anomaly", "absence"})
_EMPTY_ROOT = hashlib.sha256(b"").digest()
_DASH = "—"
SIG_ED25519 = 0x01


class CheckpointRefused(CertLedgerError):
    """A checkpoint was refused: wrong key, wrong origin, or not a checkpoint at all."""


@dataclass(frozen=True, slots=True)
class Signer:
    """An injected signing key: its note name, its 32-byte Ed25519 public key, and the signing call.

    `sign` is whatever the caller holds (`Ed25519PrivateKey.sign` for a software key). The key never
    lives in this repository.
    """

    name: str
    public_key: bytes
    sign: Callable[[bytes], bytes]


def signer_verifier(signer: Signer) -> c2sp.Verifier:
    return c2sp.ed25519_verifier(signer.name, signer.public_key)


class OwnLog:
    """An append-only Merkle log of our own published items."""

    def __init__(self, origin: str) -> None:
        if not origin or "\n" in origin:
            raise ValueError("a log origin is one non-empty line")
        self.origin = origin
        self._leaves: list[bytes] = []

    @property
    def size(self) -> int:
        return len(self._leaves)

    def append(self, kind: str, body: bytes) -> int:
        """Record one published item; return its leaf index. Only the kinds we publish are accepted."""
        if kind not in PUBLISHED_KINDS:
            raise ValueError(f"{kind!r} is not something certledger publishes")
        self._leaves.append(kind.encode("ascii") + b"\n" + body)
        return len(self._leaves) - 1

    def leaf(self, index: int) -> bytes:
        return self._leaves[index]

    def root(self, size: int | None = None) -> bytes:
        count = self.size if size is None else size
        if not 0 <= count <= self.size:
            raise ValueError(f"no tree of size {count} in a log of {self.size}")
        return _EMPTY_ROOT if count == 0 else merkle.tree_hash(self._leaves[:count])

    def inclusion_proof(self, index: int, size: int | None = None) -> tuple[bytes, ...]:
        count = self.size if size is None else size
        return tuple(merkle.inclusion_path(index, self._leaves[:count]))

    def consistency_proof(self, first: int, second: int | None = None) -> tuple[bytes, ...]:
        """RFC 9162 section 2.1.4.1 proof that the tree of `first` leaves is a prefix of `second`."""
        count = self.size if second is None else second
        if first == 0 or first == count:
            return ()
        return tuple(merkle.consistency_path(first, self._leaves[:count]))

    def checkpoint(self, signer: Signer) -> bytes:
        return sign_checkpoint(self.origin, self.size, self.root(), signer)


def sign_checkpoint(origin: str, size: int, root_hash: bytes, signer: Signer) -> bytes:
    """A C2SP signed note whose text is a tlog-checkpoint, with one type 0x01 signature."""
    if len(root_hash) != 32:
        raise ValueError("a root hash is 32 bytes")
    text = f"{origin}\n{size}\n{base64.b64encode(root_hash).decode('ascii')}\n".encode()
    key_id = c2sp.key_id(signer.name, SIG_ED25519, signer.public_key)
    blob = key_id.to_bytes(4, "big") + signer.sign(text)
    line = f"{_DASH} {signer.name} {base64.b64encode(blob).decode('ascii')}\n"
    return text + b"\n" + line.encode()


@dataclass(frozen=True, slots=True)
class CheckpointRecord:
    """An accepted checkpoint, with the signed bytes kept as proof."""

    origin: str
    tree_size: int
    root_hash: bytes
    signed: bytes
    accepted_utc: str
    bootstrap: bool


def _read(data: bytes, verifier: c2sp.Verifier, origin: str | None) -> c2sp.Checkpoint:
    try:
        parsed, _ = c2sp.verify_checkpoint(data, [verifier])
    except (VerificationError, c2sp.NoteError) as exc:
        raise CheckpointRefused(f"checkpoint refused: {exc}") from exc
    if origin is not None and parsed.origin != origin:
        raise CheckpointRefused(f"checkpoint is for origin {parsed.origin!r}, not {origin!r}")
    if parsed.size == 0 and parsed.root_hash != _EMPTY_ROOT:
        raise CheckpointRefused("an empty tree has the hash of the empty string")
    return parsed


def _consistent(
    first: int, first_root: bytes, second: int, second_root: bytes, proof: Sequence[bytes]
) -> bool:
    """Is the tree (first, first_root) a prefix of (second, second_root)? Equal sizes need equal roots."""
    if first == second:
        return first_root == second_root
    if first == 0:
        return True
    return bool(merkle.verify_consistency(first, second, tuple(proof), first_root, second_root))


class OwnCheckpointStore:
    """Our own accepted checkpoints, monotonic, in the manner of `heads.HeadStore`."""

    def __init__(self, origin: str, verifier: c2sp.Verifier) -> None:
        self.origin = origin
        self._verifier = verifier
        self._history: list[CheckpointRecord] = []

    def current(self) -> CheckpointRecord | None:
        return self._history[-1] if self._history else None

    def history(self) -> tuple[CheckpointRecord, ...]:
        return tuple(self._history)

    def accept(self, data: bytes, consistency: tuple[bytes, ...] | None = None) -> CheckpointRecord:
        parsed = _read(data, self._verifier, self.origin)
        previous = self.current()
        if previous is not None:
            if parsed.size < previous.tree_size:
                raise TreeShrank(
                    f"our checkpoint went backwards, {previous.tree_size} -> {parsed.size}; "
                    "an incident (I4), not corrected"
                )
            if parsed.size == previous.tree_size:
                if parsed.root_hash != previous.root_hash:
                    raise HeadDivergence(
                        f"our checkpoint at size {parsed.size} has two roots, "
                        f"{previous.root_hash.hex()} and {parsed.root_hash.hex()}"
                    )
            elif previous.tree_size > 0:
                if consistency is None:
                    raise MissingConsistencyProof(
                        f"growth {previous.tree_size} -> {parsed.size} needs a consistency proof"
                    )
                if not _consistent(
                    previous.tree_size,
                    previous.root_hash,
                    parsed.size,
                    parsed.root_hash,
                    consistency,
                ):
                    raise BadConsistencyProof(
                        f"the proof for {previous.tree_size} -> {parsed.size} does not verify"
                    )
        record = CheckpointRecord(
            origin=parsed.origin,
            tree_size=parsed.size,
            root_hash=parsed.root_hash,
            signed=data,
            accepted_utc=datetime.now(UTC).isoformat(),
            bootstrap=previous is None,
        )
        self._history.append(record)
        return record


class MirrorVerdict(Enum):
    AGREE = "agree"
    MIRROR_LAGS = "mirror-lags"  # older and provably a prefix: not an alarm
    OURS_BEHIND = "ours-behind"  # the mirror holds a newer consistent checkpoint: we lost data
    SPLIT_VIEW = "split-view"  # same size with two roots, or an inconsistent pair
    UNPROVEN = "unproven"  # different sizes and no proof either way: neither agree nor alarm
    MIRROR_UNVERIFIED = "mirror-unverified"  # the mirror's copy is not signed by our key


@dataclass(frozen=True, slots=True)
class MirrorComparison:
    """The outcome of one mirror diff, with both signed checkpoints kept as proof."""

    verdict: MirrorVerdict
    ours: bytes
    mirror: bytes
    detail: str

    @property
    def alarming(self) -> bool:
        return self.verdict in (
            MirrorVerdict.SPLIT_VIEW,
            MirrorVerdict.OURS_BEHIND,
            MirrorVerdict.MIRROR_UNVERIFIED,
        )


ProofSource = Callable[[int, int], tuple[bytes, ...]]


def compare_with_mirror(
    ours: bytes,
    mirror: bytes | Callable[[], bytes] | OwnCheckpointStore,
    verifier: c2sp.Verifier,
    *,
    proof: ProofSource | None = None,
) -> MirrorComparison:
    """Diff our latest signed checkpoint against a mirror's copy (the row's gate, I9).

    `mirror` is bytes, a callable returning bytes (a fetch the caller owns), or a second store.
    `proof(first, second)` supplies a consistency proof between two sizes of our tree (from
    `OwnLog.consistency_proof`, or fetched); without one, a difference in size is `UNPROVEN`.
    """
    if isinstance(mirror, OwnCheckpointStore):
        current = mirror.current()
        if current is None:
            raise CheckpointRefused("the mirror store holds no checkpoint")
        mirror_bytes = current.signed
    elif callable(mirror):
        mirror_bytes = mirror()
    else:
        mirror_bytes = mirror

    mine = _read(ours, verifier, None)
    try:
        theirs = _read(mirror_bytes, verifier, mine.origin)
    except CheckpointRefused as exc:
        return MirrorComparison(MirrorVerdict.MIRROR_UNVERIFIED, ours, mirror_bytes, str(exc))

    def result(verdict: MirrorVerdict, detail: str) -> MirrorComparison:
        return MirrorComparison(verdict, ours, mirror_bytes, detail)

    if mine.size == theirs.size:
        if mine.root_hash == theirs.root_hash:
            return result(MirrorVerdict.AGREE, f"both at size {mine.size} with one root")
        return result(
            MirrorVerdict.SPLIT_VIEW,
            f"size {mine.size} has two roots, ours {mine.root_hash.hex()} and the mirror's "
            f"{theirs.root_hash.hex()}",
        )
    older, newer = (theirs, mine) if theirs.size < mine.size else (mine, theirs)
    supplied = () if older.size == 0 else (proof(older.size, newer.size) if proof else None)
    if supplied is None:
        return result(
            MirrorVerdict.UNPROVEN,
            f"sizes {mine.size} and {theirs.size} differ and no consistency proof was given",
        )
    if not _consistent(older.size, older.root_hash, newer.size, newer.root_hash, supplied):
        return result(
            MirrorVerdict.SPLIT_VIEW,
            f"the trees of size {older.size} and {newer.size} are not consistent",
        )
    if theirs.size < mine.size:
        return result(
            MirrorVerdict.MIRROR_LAGS,
            f"the mirror at {theirs.size} is a prefix of our {mine.size}",
        )
    return result(
        MirrorVerdict.OURS_BEHIND,
        f"the mirror holds {theirs.size}, ahead of our {mine.size}: our record was rolled back",
    )
