"""Sample preserved harvest bytes and run them through the parsers that consume them.

Proves usefulness of CERTLEDGER_DATA/entries without stopping the downloaders: opens
shard/tile files read-only, parses leaves, runs attribution, and extracts key material
via asn1core. Reports counts — never a weak-key verdict.

  python tools/validate_harvest.py
  python tools/validate_harvest.py --slug digicert-sphinx2026h1 --limit 2000
"""

from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "asn1core"))
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent / "pkix"))
sys.path.insert(0, str(ROOT.parent / "sigwire"))
sys.path.insert(0, str(ROOT))

from asn1core import Asn1Error, certificate_parts, parse_certificate  # noqa: E402
from asn1core.keys import key_material  # noqa: E402
from ctspy import entry as ctentry  # noqa: E402
from ctspy import tiles as ct_tiles  # noqa: E402
from ctspy.errors import CtspyError  # noqa: E402

from certledger.attribution import attribute_bytes  # noqa: E402
from certledger.datapath import data_root  # noqa: E402
from certledger.harvestio import iter_cle1_file  # noqa: E402


def leaf_cert_bytes(leaf: bytes, extra: bytes) -> tuple[str, bytes | None]:
    """Return (kind, certificate DER or None for opaque)."""
    try:
        parsed = ctentry.MerkleTreeLeaf.parse(leaf)
    except CtspyError:
        return "opaque_leaf", None
    signed = parsed.entry.entry
    if isinstance(signed, ctentry.PrecertEntry):
        # Precert leaf holds TBS; chain/precert in extra_data.
        try:
            bundle = ctentry.parse_extra_data(parsed, extra)
        except CtspyError:
            return "precert", None
        return "precert", bundle.precertificate if hasattr(bundle, "precertificate") else None
    try:
        bundle = ctentry.parse_extra_data(parsed, extra)
    except CtspyError:
        return "x509", None
    return "x509", bundle.certificate


def classify_key(der: bytes) -> str:
    try:
        parse_certificate(der, lenient_values=True)
    except Asn1Error:
        try:
            parse_certificate(der)  # type: ignore[call-arg]
        except Exception:
            return "unreadable_cert"
    try:
        parts = certificate_parts(der)
        spki = parts.subject_public_key_info
    except Exception:
        # Fall back: re-encode path may differ; try material from certificate object if exposed.
        return "no_spki"
    try:
        material = key_material(spki, lenient=True)
    except Exception as exc:
        return f"key_error:{type(exc).__name__}"
    kind = (
        getattr(material, "kind", None)
        or getattr(material, "type", None)
        or type(material).__name__
    )
    curve = getattr(material, "curve", None) or getattr(material, "curve_oid", None)
    if curve is not None:
        return f"{kind}:{curve}"
    bits = getattr(material, "n_bits", None) or getattr(material, "modulus_bits", None)
    if bits is not None:
        return f"{kind}:{bits}"
    return str(kind)


def validate_entries(slug_dir: Path, limit: int) -> dict:
    shards = sorted(slug_dir.glob("shard-*.cle1"))
    stats: dict = {
        "slug": slug_dir.name,
        "kind": "entries",
        "shards": len(shards),
        "sampled": 0,
        "kinds": collections.Counter(),
        "attribution": collections.Counter(),
        "keys": collections.Counter(),
        "parse_errors": 0,
        "first_error": None,
    }
    if not shards:
        return stats
    for index, leaf, extra in iter_cle1_file(shards[0]):
        if stats["sampled"] >= limit:
            break
        stats["sampled"] += 1
        try:
            kind, cert = leaf_cert_bytes(leaf, extra)
            stats["kinds"][kind] += 1
            attr = attribute_bytes(leaf, extra)
            stats["attribution"][
                attr.verdict.value if hasattr(attr.verdict, "value") else str(attr.verdict)
            ] += 1
            if cert:
                stats["keys"][classify_key(cert)] += 1
            elif kind == "precert":
                # Try precertificate bytes from extra via ctspy if leaf path lacked them.
                try:
                    parsed = ctentry.MerkleTreeLeaf.parse(leaf)
                    bundle = ctentry.parse_extra_data(parsed, extra)
                    pre = getattr(bundle, "precertificate", None) or getattr(
                        bundle, "certificate", None
                    )
                    if pre:
                        stats["keys"][classify_key(pre)] += 1
                except Exception:
                    stats["keys"]["precert_no_der"] += 1
        except Exception as exc:
            stats["parse_errors"] += 1
            if stats["first_error"] is None:
                stats["first_error"] = f"index={index}: {type(exc).__name__}: {exc}"
    return stats


def validate_tiles(slug_dir: Path, limit: int) -> dict:
    tiles = (
        sorted((slug_dir / "tiles").glob("tile-data-*.bin"))
        if (slug_dir / "tiles").is_dir()
        else []
    )
    stats: dict = {
        "slug": slug_dir.name,
        "kind": "tiles",
        "tiles_on_disk": len(tiles),
        "sampled_tiles": 0,
        "leaves": 0,
        "kinds": collections.Counter(),
        "keys": collections.Counter(),
        "issuers_on_disk": len(list((slug_dir / "issuers").glob("*.der")))
        if (slug_dir / "issuers").is_dir()
        else 0,
        "parse_errors": 0,
        "first_error": None,
    }
    for path in tiles:
        if stats["leaves"] >= limit:
            break
        stats["sampled_tiles"] += 1
        try:
            leaves = ct_tiles.parse_data_tile(path.read_bytes())
        except CtspyError as exc:
            stats["parse_errors"] += 1
            if stats["first_error"] is None:
                stats["first_error"] = f"{path.name}: {exc}"
            continue
        for leaf in leaves:
            if stats["leaves"] >= limit:
                break
            stats["leaves"] += 1
            ts = leaf.timestamped_entry
            entry = ts.entry
            if isinstance(entry, ctentry.X509Entry):
                stats["kinds"]["x509"] += 1
                stats["keys"][classify_key(entry.certificate)] += 1
            elif isinstance(entry, ctentry.PrecertEntry):
                stats["kinds"]["precert"] += 1
                pre = leaf.pre_certificate
                if pre:
                    stats["keys"][classify_key(pre)] += 1
                else:
                    stats["keys"]["precert_no_der"] += 1
            else:
                stats["kinds"]["other"] += 1
    return stats


def render(stats: dict) -> str:
    lines = [f"== {stats['slug']} ({stats['kind']}) =="]
    for key, value in stats.items():
        if key in {"slug", "kind"}:
            continue
        if isinstance(value, collections.Counter):
            if value:
                lines.append(f"  {key}:")
                for item, count in value.most_common(12):
                    lines.append(f"    {item}: {count}")
        else:
            lines.append(f"  {key}: {value}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--slug", action="append", dest="slugs")
    parser.add_argument("--limit", type=int, default=500, help="max leaves per slug")
    args = parser.parse_args(argv)

    root = data_root() / "entries"
    if args.slugs:
        dirs = [root / slug for slug in args.slugs]
    else:
        # One RFC 6962 rejected, one readonly, one tiled — enough to prove both paths.
        preferred = [
            "digicert-sphinx2026h1",
            "sectigo-sabre2026h2",
            "ipng-networks-gouda2026h1",
        ]
        dirs = [root / name for name in preferred if (root / name).is_dir()]
        if not dirs:
            dirs = sorted(p for p in root.iterdir() if p.is_dir())[:3]

    print(f"CERTLEDGER_DATA entries under {root}", flush=True)
    failures = 0
    for path in dirs:
        if not path.is_dir():
            print(f"missing {path}", flush=True)
            failures += 1
            continue
        cursor = json.loads((path / "cursor.json").read_text(encoding="utf-8"))
        schema = cursor.get("schema", "")
        if "tiles" in schema:
            stats = validate_tiles(path, args.limit)
        else:
            stats = validate_entries(path, args.limit)
        print(render(stats), flush=True)
        if stats.get("parse_errors"):
            failures += 1
        if stats.get("sampled", stats.get("leaves", 0)) == 0:
            failures += 1
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
