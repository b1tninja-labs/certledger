"""`cl.host-evidence`: CT history by host name, with the coverage that makes an empty answer readable.

Input is the host list `pkgtrust.hosts/1` writes; output is `certledger.host-evidence/2`, one row per host,
deterministic and byte-stable (sorted keys, no wall clock). The `coverage` block is mandatory. A host with no
hits in a store nobody has walked is *not walked*, which is a different sentence from "no certificate", and a
host with no hits in a completely walked single log is "none seen, one path": invariant I5 forbids any single
path from supporting a "not in the log" claim, so `may_claim_absent` is False in every row this module can
produce until `cl.multi-path` lands. The grade is derived from the walk reports and the hits, never passed in,
for the same reason `states.assess` is the only producer of a publication state.

Schema `/2` (`cl.host-evidence-issuer-label`) changed one thing in `/1`: each `answer.*.issuers` row used to
say `issuer_key_hash` for every certificate, but only a precert entry has one - the leaf's signed
`issuer_key_hash` (RFC6962§3.2¶8). For an x509 entry the value was the SHA-256 of `chain[0]`'s SPKI, taken
from `extra_data`, which RFC 6962 section 4.6 leaves unsigned. Each issuer row now carries exactly one of
`issuer_key_hash` (signed, `"authenticated": true`), `chain_asserted_issuer_spki_sha256` (unsigned,
`"authenticated": false`) or `"issuer_unknown": true`. A renamed key under the old schema id would break a
reader silently, and keeping the old key would keep the mislabel, so the id moved instead. `/2` also counts
`precert_binding_mismatches`: precert hits whose stored precertificate is not the document the log signed.
The validity window of a precert hit is the leaf's, never the stored precertificate's (trust model I2).

Hosts are reference names: a U-label host is queried as its A-label (RFC9525§6.3¶3, `names.reference_name`).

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

from .coverage import _runs
from .entries import EntryRecord, EntryStore
from .names import MAX_NAME_OCTETS, NameIndex, _is_idn, reference_name, wildcard_parents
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

SCHEMA = "certledger.host-evidence/2"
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
    name = reference_name(folded)
    if name is None:
        return None, "not an IDNA 2008 name" if _is_idn(folded) else "not a DNS reference name"
    return name, None


@dataclass(frozen=True, slots=True)
class HostEvidence:
    host: str
    row: dict[str, Any]


def _unfetched(positions: Sequence[int], size: int) -> list[list[int]]:
    """Every range of [0, size) the store does not hold. Derived from the store, not from recorded gaps.

    A resumed pass (`LogWalk.run(start=n)`) records no gap for the prefix it never asked for, so the report's
    gaps alone would read as "nothing unfetched" over a partial store.
    """
    out: list[list[int]] = []
    cursor = 0
    for start, end in _runs(positions, size):
        if start > cursor:
            out.append([cursor, start])
        cursor = end
    if cursor < size:
        out.append([cursor, size])
    return out


def _coverage(store: EntryStore, walks: Mapping[bytes, WalkReport]) -> dict[str, Any]:
    logs = sorted({record.log_id for record in store.entries()} | set(walks))
    rows: list[dict[str, Any]] = []
    for log_id in logs:
        report = walks.get(log_id)
        if report is None:
            rows.append({"log_id": log_id.hex(), "walked": False, "complete": False})
            continue
        positions = store.positions(log_id)
        unfetched = _unfetched(positions, report.tree_size)
        rows.append(
            {
                "log_id": log_id.hex(),
                "walked": True,
                "complete": report.complete,
                "tree_size": report.tree_size,
                "entries_held": report.tree_size - sum(end - start for start, end in unfetched),
                "unfetched_ranges": unfetched,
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
    """The signed validity window: the leaf's TBSCertificate for a precert, never the stored copy (I2)."""
    parsed = record.signed_certificate()
    return None if parsed is None else (parsed.validity.not_before, parsed.validity.not_after)


def _issuer_label(record: EntryRecord) -> tuple[str, str]:
    """(key, value) naming where an issuer value came from. Only a precert leaf signs `issuer_key_hash`."""
    if record.issuer is None:
        return "issuer_unknown", ""
    if record.issuer_authenticated:
        return "issuer_key_hash", record.issuer.hex()
    return "chain_asserted_issuer_spki_sha256", record.issuer.hex()


def _issuer_row(label: str, value: str, count: int) -> dict[str, Any]:
    if label == "issuer_unknown":
        return {"issuer_unknown": True, "authenticated": False, "certificates": count}
    return {label: value, "authenticated": label == "issuer_key_hash", "certificates": count}


def _answer(hits: Mapping[bytes, tuple[EntryRecord, ...]]) -> dict[str, Any]:
    issuers: dict[tuple[str, str], int] = {}
    starts: list[datetime.datetime] = []
    ends: list[datetime.datetime] = []
    for rows in hits.values():
        first = rows[0]
        key = _issuer_label(first)
        issuers[key] = issuers.get(key, 0) + 1
        window = _window(first)
        if window:
            starts.append(window[0])
            ends.append(window[1])
    return {
        "entry_count": sum(len(rows) for rows in hits.values()),
        "certificate_count": len(hits),
        "issuers": [
            _issuer_row(label, value, issuers[label, value]) for label, value in sorted(issuers)
        ],
        "first_not_before": min(starts).isoformat() if starts else None,
        "last_not_after": max(ends).isoformat() if ends else None,
        "sct_bearing": sum(1 for rows in hits.values() if rows[0].has_sct_extension),
        "precert_binding_mismatches": sum(
            1
            for rows in hits.values()
            for record in rows
            if record.precert_binding is not None and record.precert_binding.status == "mismatch"
        ),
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
    """Turn a decoded `pkgtrust.hosts/1` document into `certledger.host-evidence/2`."""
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
