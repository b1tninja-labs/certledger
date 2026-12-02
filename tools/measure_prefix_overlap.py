"""Overlap of two preserved CT prefixes, from index 0 upward.

The tail comparison that sized the harvest joined on the entry's own bytes, not
the leaf hash: the leaf carries the log's submission timestamp, so one
certificate has a different leaf hash in every log. The key here is the same
shape. An x509 entry contributes SHA-256 of the certificate in the leaf. A
precert entry contributes SHA-256 of the TBSCertificate in the leaf. The entry
kind stays in the key, so a precert and a final certificate are never one
identity.

Reads ``shard-*.cle1`` through ``certledger.harvestio.iter_entry_store``. A
short tail, the kind a preserve process leaves while it is still appending, ends
that side at the last complete record. This tool does not fetch and does not
lock the shard files.

  python tools/measure_prefix_overlap.py --left digicert-sphinx2026h1 --right digicert-wyvern2026h1 --limit 20000
  python tools/measure_prefix_overlap.py --left digicert-sphinx2026h1 --right sectigo-sabre2026h1 --limit 5000
"""

from __future__ import annotations

import argparse
import hashlib
import sys
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "asn1core"))
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent / "pkix"))
sys.path.insert(0, str(ROOT.parent / "idnawire"))
sys.path.insert(0, str(ROOT.parent / "sigwire"))
sys.path.insert(0, str(ROOT))

from ctspy.entry import MerkleTreeLeaf, PrecertEntry, X509Entry  # noqa: E402
from ctspy.errors import CtspyError  # noqa: E402

from certledger.datapath import DataPathUnset, data_root  # noqa: E402
from certledger.harvestio import HarvestFormatError, iter_entry_store  # noqa: E402

Identity = tuple[str, bytes]


@dataclass(frozen=True, slots=True)
class Prefix:
    """Identities in one log's prefix ``[0, limit)``."""

    slug: str
    read: int
    distinct: int
    unreadable: int
    truncated: bool


@dataclass(frozen=True, slots=True)
class Overlap:
    """Set overlap of two prefixes. ``left`` and ``right`` in the ratio are distinct counts."""

    left: Prefix
    right: Prefix
    shared: int
    left_only: int
    right_only: int

    @property
    def denominator(self) -> int:
        return min(self.left.distinct, self.right.distinct)

    @property
    def ratio(self) -> float:
        denom = self.denominator
        if denom == 0:
            return 0.0
        return self.shared / denom


def entry_identity(leaf: bytes) -> Identity | None:
    """``(kind, sha256)`` for a readable v1 leaf, or None when the leaf cannot be framed.

    x509: SHA-256 of the certificate octets in the leaf. precert: SHA-256 of the
    leaf's TBSCertificate. The kind is part of the key so those two hashes are
    never treated as the same certificate.
    """
    try:
        signed = MerkleTreeLeaf.parse(leaf).entry.entry
    except CtspyError:
        return None
    if isinstance(signed, X509Entry):
        return ("x509", hashlib.sha256(signed.certificate).digest())
    if isinstance(signed, PrecertEntry):
        return ("precert", hashlib.sha256(signed.tbs_certificate).digest())
    return None


def collect_prefix(slug_dir: Path, slug: str, limit: int) -> tuple[Prefix, set[Identity]]:
    """Identities with index in ``[0, limit)``, in store order, stopping at a torn tail."""
    if limit < 0:
        raise ValueError("limit must be >= 0")
    keys: set[Identity] = set()
    read = 0
    unreadable = 0
    truncated = False
    try:
        for index, leaf, _extra in iter_entry_store(slug_dir):
            if index >= limit:
                break
            read += 1
            ident = entry_identity(leaf)
            if ident is None:
                unreadable += 1
            else:
                keys.add(ident)
    except HarvestFormatError as exc:
        # A preserve process appends the live shard. The incomplete tail is not another entry.
        if "truncated" not in str(exc):
            raise
        truncated = True
    prefix = Prefix(
        slug=slug,
        read=read,
        distinct=len(keys),
        unreadable=unreadable,
        truncated=truncated,
    )
    return prefix, keys


def measure(left_dir: Path, right_dir: Path, *, left: str, right: str, limit: int) -> Overlap:
    """Overlap of the two prefixes. Within one prefix a repeated identity counts once."""
    left_prefix, left_keys = collect_prefix(left_dir, left, limit)
    right_prefix, right_keys = collect_prefix(right_dir, right, limit)
    shared = left_keys & right_keys
    return Overlap(
        left=left_prefix,
        right=right_prefix,
        shared=len(shared),
        left_only=len(left_keys - right_keys),
        right_only=len(right_keys - left_keys),
    )


def format_report(result: Overlap) -> str:
    """The four figures the comparison is for, plus the counts the ratio divides."""
    lines = [
        _side_line("left", result.left),
        _side_line("right", result.right),
        f"shared={result.shared}",
        f"left_only={result.left_only}",
        f"right_only={result.right_only}",
        (f"ratio={result.ratio:.6f} shared/min(left,right)={result.shared}/{result.denominator}"),
    ]
    return "\n".join(lines) + "\n"


def _side_line(role: str, prefix: Prefix) -> str:
    text = (
        f"{role}={prefix.slug} read={prefix.read} distinct={prefix.distinct} "
        f"unreadable={prefix.unreadable}"
    )
    if prefix.truncated:
        text += " truncated=1"
    return text


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--left", required=True, help="entry-directory slug")
    parser.add_argument("--right", required=True, help="entry-directory slug")
    parser.add_argument(
        "--limit",
        type=int,
        default=5000,
        help="prefix length from index 0 (default 5000)",
    )
    parser.add_argument(
        "--entries",
        type=Path,
        default=None,
        help="directory of slug stores (default: CERTLEDGER_DATA/entries)",
    )
    args = parser.parse_args(argv)
    if args.limit < 0:
        raise SystemExit("--limit must be >= 0")
    for slug in (args.left, args.right):
        if slug != Path(slug).name or slug in {".", ".."}:
            raise SystemExit(f"slug must be a single directory name, not {slug!r}")
    if args.entries is None:
        try:
            entries = data_root() / "entries"
        except DataPathUnset as exc:
            raise SystemExit(str(exc)) from exc
    else:
        entries = args.entries
    left_dir = entries / args.left
    right_dir = entries / args.right
    missing = [path for path in (left_dir, right_dir) if not path.is_dir()]
    if missing:
        for path in missing:
            print(f"no entry store directory at {path}", file=sys.stderr)
        return 1
    result = measure(left_dir, right_dir, left=args.left, right=args.right, limit=args.limit)
    sys.stdout.write(format_report(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
