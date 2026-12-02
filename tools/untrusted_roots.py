"""Name the untrusted roots in stored CA catalogs.

A stored chain that ended on a certificate, where that log's get-roots list
does not include the certificate. The list is the capture in
`CERTLEDGER_DATA/anchors/index.json`. Subordinates are not rows. The JSON is
written beside the catalogs. It is a suspicion of possible spam, and it does
not decide that a certificate is malicious.

  python tools/untrusted_roots.py
  python tools/untrusted_roots.py --catalog path\\to\\ca-catalog.json
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent))

from asn1core import Asn1Error, parse_certificate  # noqa: E402

from certledger.datapath import data_root  # noqa: E402
from certledger.errors import CertLedgerError  # noqa: E402
from certledger.untrusted import findings, load_listed_index  # noqa: E402

SCHEMA = "certledger.untrusted-root/1"
LIMITS = (
    "an untrusted root is a certificate a stored chain ended on, and that log's get-roots list does not include the certificate",
    "get-roots is unsigned; a completed TLS handshake is not authenticity",
    "the suspicion is possible spam; this record does not decide that the certificate is malicious",
    "a subordinate CA has an issuer edge and is not an untrusted root",
    "also_listed_by counts other logs whose get-roots list includes the same certificate",
    "this file is the catalogs it was given, not every chain and not unlogged issuance",
)


def _stamp() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _name(der_b64: object) -> str:
    if not isinstance(der_b64, str) or der_b64 == "":
        return ""
    try:
        der = base64.b64decode(der_b64, validate=True)
        parsed = parse_certificate(der)
    except (ValueError, Asn1Error):
        return ""
    return parsed.subject.common_name or parsed.subject.rfc4514()


def _log_names(catalog: dict[str, Any]) -> dict[str, str]:
    names: dict[str, str] = {}
    for log in catalog.get("logs") or []:
        if isinstance(log, dict) and isinstance(log.get("log_id"), str):
            names[log["log_id"]] = str(log.get("url") or "")
    return names


def _subjects(catalog: dict[str, Any]) -> dict[str, str]:
    subjects: dict[str, str] = {}
    for ca in catalog.get("cas") or []:
        if isinstance(ca, dict) and isinstance(ca.get("sha256"), str):
            subjects[ca["sha256"]] = _name(ca.get("der_b64"))
    return subjects


def collect(catalogs: list[Path], listed: dict[str, frozenset[str]]) -> dict[str, Any]:
    rows: list[dict[str, Any]] = []
    for path in catalogs:
        catalog = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(catalog, dict):
            continue
        names = _log_names(catalog)
        subjects = _subjects(catalog)
        for row in findings(catalog, listed):
            row = dict(row)
            row["catalog"] = path.name
            row["log_url"] = names.get(row["log_id"], "")
            row["subject"] = subjects.get(row["sha256"], "")
            rows.append(row)
    rows.sort(key=lambda row: (row["catalog"], row["log_id"], row["sha256"]))
    return {
        "schema": SCHEMA,
        "written_utc": _stamp(),
        "limits": list(LIMITS),
        "logs_with_get_roots": len(listed),
        "rows": rows,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--catalog", type=Path, action="append", default=None)
    parser.add_argument("--index", type=Path, default=None)
    parser.add_argument("--out", type=Path, default=None)
    args = parser.parse_args(argv)
    try:
        root = data_root()
    except CertLedgerError as exc:
        raise SystemExit(str(exc)) from exc
    index = args.index if args.index is not None else root / "anchors" / "index.json"
    catalogs = args.catalog
    if not catalogs:
        catalogs = sorted((root / "artifacts").glob("ca-catalog-1-*-limit5000.json"))
    listed = load_listed_index(index)
    document = collect(catalogs, listed)
    out = args.out if args.out is not None else root / "artifacts" / "untrusted-roots.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(
        f"logs_with_get_roots={document['logs_with_get_roots']} rows={len(document['rows'])} -> {out}",
        flush=True,
    )
    for row in document["rows"]:
        subject = row["subject"] or row["sha256"][:16]
        print(
            f"{row['catalog']}  {subject}  also_listed_by={row['also_listed_by']}",
            flush=True,
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
