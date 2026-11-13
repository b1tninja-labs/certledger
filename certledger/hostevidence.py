"""`cl.host-evidence`: CT history by host name, with the coverage that makes an empty answer readable.

Input is the host list `pkgtrust.hosts/1` writes; output is `certledger.host-evidence/1`, one row per host,
deterministic and byte-stable (sorted keys, no wall clock). The `coverage` block is mandatory. A host with no
hits in a store nobody has walked is *not walked*, which is a different sentence from "no certificate", and a
host with no hits in a completely walked single log is "none seen, one path": invariant I5 forbids any single
path from supporting a "not in the log" claim, so `may_claim_absent` is False in every row this module can
produce until `cl.multi-path` lands. The grade is derived from the walk reports and the hits, never passed in,
for the same reason `states.assess` is the only producer of a publication state.

Nothing here reaches the network. A name lookup is not something RFC 6962/9162 logs offer, so answers exist
only for what a walk has already stored.
"""

from __future__ import annotations

import datetime
import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any

from .entries import EntryRecord, EntryStore, _parse_lenient
from .names import MAX_NAME_OCTETS, NameIndex, _valid_reference, wildcard_parents
from .walk import WalkReport

__all__ = [
    "INPUT_SCHEMA",
    "SCHEMA",
    "HostEvidence",
    "document",
    "evidence",
    "normalise_host",
    "render",
    "sha256_of",
]

SCHEMA = "certledger.host-evidence/1"
INPUT_SCHEMA = "pkgtrust.hosts/1"


def normalise_host(host: str) -> tuple[str | None, str | None]:
    """(query name, refusal reason). A hostile string is refused with a reason and never queried verbatim."""
    if any(ord(char) < 0x20 for char in host):
        return None, "control character"
    folded = host.strip().lower()
    folded = folded.removesuffix(".")
    if not folded:
        return None, "empty"
    if len(folded) > MAX_NAME_OCTETS:
        return None, f"longer than {MAX_NAME_OCTETS} octets"
    if not _valid_reference(folded):
        return None, "not a DNS reference name"
    return folded, None


@dataclass(frozen=True, slots=True)
class HostEvidence:
    host: str
    row: dict[str, Any]


def _coverage(store: EntryStore, walks: Mapping[bytes, WalkReport]) -> dict[str, Any]:
    logs = sorted({record.log_id for record in store.entries()} | set(walks))
    rows: list[dict[str, Any]] = []
    for log_id in logs:
        report = walks.get(log_id)
        if report is None:
            rows.append({"log_id": log_id.hex(), "walked": False, "complete": False})
            continue
        rows.append(
            {
                "log_id": log_id.hex(),
                "walked": True,
                "complete": report.complete,
                "tree_size": report.tree_size,
                "entries_held": report.entries,
                "unfetched_ranges": [[gap.start, gap.end] for gap in report.gaps],
            }
        )
    if not any(row["walked"] for row in rows):
        state = "not-walked"
    elif all(row["complete"] for row in rows):
        state = "complete-single-path"
    else:
        state = "partial"
    # Even "complete-single-path" cannot support absence: I5 wants two path classes, `cl.multi-path` is open.
    return {"state": state, "logs": rows, "may_claim_absent": False}


def _window(record: EntryRecord) -> tuple[datetime.datetime, datetime.datetime] | None:
    if record.certificate is None:
        return None
    parsed, _, _ = _parse_lenient(record.certificate)
    return None if parsed is None else (parsed.validity.not_before, parsed.validity.not_after)


def _answer(hits: Mapping[bytes, tuple[EntryRecord, ...]]) -> dict[str, Any]:
    issuers: dict[str, int] = {}
    starts: list[datetime.datetime] = []
    ends: list[datetime.datetime] = []
    for rows in hits.values():
        first = rows[0]
        key = first.issuer.hex() if first.issuer else "unknown"
        issuers[key] = issuers.get(key, 0) + 1
        window = _window(first)
        if window:
            starts.append(window[0])
            ends.append(window[1])
    return {
        "entry_count": sum(len(rows) for rows in hits.values()),
        "certificate_count": len(hits),
        "issuers": [
            {"issuer_key_hash": key, "certificates": issuers[key]} for key in sorted(issuers)
        ],
        "first_not_before": min(starts).isoformat() if starts else None,
        "last_not_after": max(ends).isoformat() if ends else None,
        "sct_bearing": sum(1 for rows in hits.values() if rows[0].has_sct_extension),
    }


def _receipts(hits: Sequence[tuple[EntryRecord, ...]]) -> list[dict[str, str]]:
    seen: dict[tuple[str, str, str], None] = {}
    for rows in hits:
        for record in rows:
            seen[(record.receipt.path_id, record.receipt.vantage, record.receipt.trust_class)] = (
                None
            )
    return [
        {"path_id": path, "vantage": vantage, "trust_class": trust}
        for path, vantage, trust in sorted(seen)
    ]


def evidence(
    host: str,
    index: NameIndex,
    store: EntryStore,
    walks: Mapping[bytes, WalkReport],
) -> HostEvidence:
    """One host's row. The grade is a function of the walks and the hits; callers cannot supply it."""
    name, refusal = normalise_host(host)
    if name is None:
        return HostEvidence(host, {"host": host, "refused": refusal})
    exact, wild_all = index.covering(name)
    wild = {key: rows for key, rows in wild_all.items() if key not in exact}
    coverage = _coverage(store, walks)
    hits = list(exact.values()) + list(wild.values())
    if hits:
        grade = "observed-unwalked" if coverage["state"] == "not-walked" else "observed"
    else:
        grade = {
            "not-walked": "not-walked",
            "partial": "none-seen-partial",
            "complete-single-path": "none-seen-single-path",
        }[coverage["state"]]
    return HostEvidence(
        host,
        {
            "host": host,
            "query": {"exact": name, "wildcard_parents": list(wildcard_parents(name))},
            "answer": {"exact": _answer(exact), "wildcard": _answer(wild)},
            "coverage": coverage,
            "grade": grade,
            "receipts": _receipts(hits),
        },
    )


def document(
    inventory: Mapping[str, Any],
    store: EntryStore,
    walks: Mapping[bytes, WalkReport],
    *,
    source_sha256: str | None = None,
) -> dict[str, Any]:
    """Turn a decoded `pkgtrust.hosts/1` document into `certledger.host-evidence/1`."""
    if inventory.get("schema") != INPUT_SCHEMA:
        raise ValueError(f"expected schema {INPUT_SCHEMA!r}, got {inventory.get('schema')!r}")
    index = NameIndex(store)
    rejected = {
        str(item.get("host") if isinstance(item, Mapping) else item)
        for item in inventory.get("rejected", [])
    }
    queried: dict[str, dict[str, Any]] = {}
    skipped: list[dict[str, str]] = []
    for row in inventory.get("hosts", []):
        host = str(row.get("host", ""))
        if row.get("ip_literal"):
            skipped.append({"host": host, "reason": "ip literal"})
        elif host in rejected:
            skipped.append({"host": host, "reason": "rejected by pkgtrust"})
        else:
            queried[host] = evidence(host, index, store, walks).row
    return {
        "schema": SCHEMA,
        "input_schema": INPUT_SCHEMA,
        "input_sha256": source_sha256,
        "claims": "CT history by name for what was stored; never 'all certificates' (trust model section 9)",
        "hosts": [queried[host] for host in sorted(queried)],
        "skipped": sorted(skipped, key=lambda item: (item["host"], item["reason"])),
    }


def render(doc: Mapping[str, Any]) -> bytes:
    """The byte-stable serialisation: sorted keys, fixed layout, ASCII, trailing newline."""
    return (json.dumps(doc, sort_keys=True, indent=2, ensure_ascii=True) + "\n").encode("ascii")


def sha256_of(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
