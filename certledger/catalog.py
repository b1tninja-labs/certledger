"""`certledger.ca-catalog/1`: the CAs stored chains showed, with issuer edges labelled by proof.

`cl.ca-catalog`. HARVEST-PLAN.md ("Leaf collection for weak-key screening") builds the CA layer before any
leaf corpus: every stored entry's chain names the sub-CAs, including ones never logged as entries of their
own. trustatlas reads the artifact and does not fetch from a log.

What an edge is allowed to mean (trust model I2). Authenticity comes only from a log signature over a pinned
key. `extra_data` is not covered by that signature. `attribution.attribute_bytes` is what turns a chain into
evidence: it checks signatures over the stored octets. An issuer edge is **signed** only when that check
verified. Every other edge the chain stated — a link the policy declined, a link that did not verify, a CA
that merely sat in the unsigned chain — is **chain-asserted**, and a chain-asserted edge proves nothing
about who issued what.

A certificate is a CA here when its basicConstraints cA is true, or when it carries the Precertificate
Signing Certificate EKU. End-entity leaves are not catalogued. The same certificate bytes in several entries
are one row; the logs and indices are the entries whose stored bytes showed it. `index` is that entry's log
index, and `where` says whether the bytes were the tree-authenticated certificate (`entry`) or `extra_data`
(`chain`).

`validate` treats the document as hostile. It returns every problem and does not raise. When the DER is
present it recomputes the certificate SHA-256, the SPKI SHA-256 and both flags from those bytes. A
certificate over `MAX_DER_BYTES` is carried as the two digests only; `validate` cannot recompute those.
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

import sigwire.verify
from asn1core import Asn1Error, Certificate, parse_certificate
from asn1core.extensions import parse_extended_key_usage
from ctspy import entry as ctentry
from ctspy.errors import CtspyError

from .attribution import (
    PRECERT_SIGNING_EKU,
    Attribution,
    LinkStatus,
    Verdict,
    attribute_bytes,
)
from .entries import certificate_ca_flag

__all__ = [
    "EDGE_KINDS",
    "MAX_DER_BYTES",
    "SCHEMA",
    "WHERES",
    "Catalog",
    "counts",
    "document",
    "render",
    "validate",
]

SCHEMA = "certledger.ca-catalog/1"
EDGE_KINDS = ("signed", "chain-asserted")
WHERES = ("entry", "chain")
#: Catalog-sized certificates keep their DER. Above this, the row keeps the two SHA-256 digests only.
MAX_DER_BYTES = 256 * 1024
_EXTENDED_KEY_USAGE = "2.5.29.37"
_HEX64 = re.compile(r"[0-9a-f]{64}")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
_MAX_B64 = 4 * ((MAX_DER_BYTES + 2) // 3)

LIMITS = (
    "an issuer edge is signed only when attribution verified that signature over the stored bytes",
    "a chain-asserted edge is the order unsigned extra_data stated; trust model I2: an unsigned chain "
    "proves nothing about who issued what",
    "where=chain means the certificate bytes were extra_data, which the log signature does not cover; "
    "where=entry means the tree-authenticated certificate",
    "index is the log index of the entry whose stored bytes showed the CA, not a claim that the CA is "
    "that leaf",
    "this catalog is the CAs in the entries it read, not every CA and not unlogged issuance",
    "cA and the Precertificate Signing Certificate EKU are read from the certificate; no trust store and "
    "no program list is consulted",
    "a certificate over the DER cap is SHA-256 and SPKI SHA-256 only; validate cannot recompute those "
    "digests or the flags",
)

_DOC_KEYS = frozenset({"schema", "written_utc", "limits", "tool", "logs", "entries_read", "cas"})
_TOOL_KEYS = frozenset({"name", "version", "command"})
_LOG_KEYS = frozenset({"log_id", "url"})
_CA_KEYS = frozenset(
    {"spki_sha256", "sha256", "der_bytes", "der_b64", "ca", "psc", "sightings", "issuers"}
)
_SIGHTING_KEYS = frozenset({"log_id", "index", "where"})
_ISSUER_KEYS = frozenset({"spki_sha256", "kind", "showings"})
_SHOWING_KEYS = frozenset({"log_id", "index"})


@dataclass
class _CaAcc:
    der: bytes
    sha256: str
    spki_sha256: str
    ca: bool
    psc: bool
    sightings: set[tuple[str, int, str]] = field(default_factory=set)
    issuers: dict[tuple[str, str], set[tuple[str, int]]] = field(default_factory=dict)


class Catalog:
    """CAs accumulated from stored leaves. `document` is what turns this into the artifact."""

    def __init__(self) -> None:
        self.entries_read = 0
        self._notes: list[str] = []
        self._logs: dict[str, str] = {}
        self._cas: dict[str, _CaAcc] = {}

    def note_log(self, log_id: bytes, url: str) -> None:
        """Name a log before observing its entries. One id, one url."""
        if len(log_id) != 32:
            raise ValueError("log_id must be 32 bytes")
        if not isinstance(url, str) or url.strip() == "":
            raise ValueError("a log needs a url")
        key = log_id.hex()
        current = self._logs.get(key)
        if current is not None and current != url:
            raise ValueError(f"log {key} already has url {current!r}")
        self._logs[key] = url

    def note(self, text: str) -> None:
        """An extra limit line (a partial read, a slug). Canonical limits are always included."""
        cleaned = text.strip()
        if cleaned and cleaned not in LIMITS and cleaned not in self._notes:
            self._notes.append(cleaned)

    def observe(
        self,
        log_id: bytes,
        index: int,
        leaf: bytes,
        extra: bytes,
        *,
        policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
    ) -> None:
        """One stored entry. A leaf that cannot be framed adds nothing and does not raise.

        `entries_read` counts the call. The CA rows come from `attribute_bytes` plus the chain certificates
        `extra_data` carried. A log id that was not `note_log`'d is not given a url, so its rows are not
        recorded: a sighting without a log name is not a catalog entry.
        """
        self.entries_read += 1
        if len(log_id) != 32 or isinstance(index, bool) or not isinstance(index, int) or index < 0:
            return
        log_hex = log_id.hex()
        if log_hex not in self._logs:
            return
        try:
            parsed = ctentry.MerkleTreeLeaf.parse(leaf)
            stored = ctentry.parse_extra_data(parsed, extra)
        except CtspyError:
            return
        certificate = getattr(stored, "certificate", None)
        chain = getattr(stored, "chain", None)
        authenticated = getattr(stored, "authenticated", None)
        if not isinstance(certificate, bytes) or not isinstance(chain, tuple):
            return
        if not isinstance(authenticated, bool):
            return
        attribution = attribute_bytes(leaf, extra, policy=policy)
        issuer = _entry_issuer(attribution)
        self._consider(
            certificate,
            log_hex,
            index,
            "entry" if authenticated else "chain",
            issuer,
        )
        for position, der in enumerate(chain):
            if not isinstance(der, bytes):
                continue
            issuer_der = chain[position + 1] if position + 1 < len(chain) else None
            issuer_edge: tuple[str, str] | None = None
            if isinstance(issuer_der, bytes):
                issuer_spki = _spki_hex(issuer_der)
                if issuer_spki is not None:
                    link = next(
                        (item for item in attribution.chain_links if item.index == position),
                        None,
                    )
                    kind = (
                        "signed"
                        if link is not None and link.status is LinkStatus.VERIFIED
                        else "chain-asserted"
                    )
                    issuer_edge = (issuer_spki, kind)
            self._consider(der, log_hex, index, "chain", issuer_edge)

    def _consider(
        self,
        der: bytes,
        log_hex: str,
        index: int,
        where: str,
        issuer: tuple[str, str] | None,
    ) -> None:
        facts = _ca_facts(der)
        if facts is None:
            return
        spki, ca, psc = facts
        digest = hashlib.sha256(der).hexdigest()
        row = self._cas.get(digest)
        if row is None:
            row = _CaAcc(der=der, sha256=digest, spki_sha256=spki, ca=ca, psc=psc)
            self._cas[digest] = row
        row.sightings.add((log_hex, index, where))
        if issuer is not None:
            row.issuers.setdefault(issuer, set()).add((log_hex, index))


def _entry_issuer(attribution: Attribution) -> tuple[str, str] | None:
    """The issuer of the logged certificate, signed only when the verdict is ATTRIBUTED."""
    issuer = attribution.issuer_spki_sha256
    if (
        attribution.verdict is Verdict.ATTRIBUTED
        and isinstance(issuer, bytes)
        and len(issuer) == 32
    ):
        return issuer.hex(), "signed"
    claimed = attribution.claimed_issuer
    if isinstance(claimed, bytes) and len(claimed) == 32:
        return claimed.hex(), "chain-asserted"
    return None


def _read(certificate: bytes) -> Certificate | None:
    """Strict DER, then lenient values, then BER. The same order `attribution` reads a chain with."""
    for der, lenient in ((True, False), (True, True), (False, False)):
        try:
            return parse_certificate(certificate, der=der, lenient_values=lenient)
        except Asn1Error:
            continue
    return None


def _spki_hex(certificate: bytes) -> str | None:
    parsed = _read(certificate)
    if parsed is None:
        return None
    return hashlib.sha256(parsed.subject_public_key_info).hexdigest()


def _psc(parsed: Certificate) -> bool:
    """True only when the EKU was read and lists the Precertificate Signing Certificate OID."""
    extension = parsed.extension(_EXTENDED_KEY_USAGE)
    if extension is None:
        return False
    try:
        return PRECERT_SIGNING_EKU in parse_extended_key_usage(extension.value)
    except Asn1Error:
        return False


def _ca_facts(der: bytes) -> tuple[str, bool, bool] | None:
    """`(spki_sha256, ca, psc)` when `der` is a CA or a Precertificate Signing Certificate."""
    parsed = _read(der)
    if parsed is None:
        return None
    ca = certificate_ca_flag(der) is True
    psc = _psc(parsed)
    if not ca and not psc:
        return None
    return hashlib.sha256(parsed.subject_public_key_info).hexdigest(), ca, psc


def document(
    catalog: Catalog,
    *,
    written_utc: str,
    command: str,
    version: str,
) -> dict[str, Any]:
    """The `certledger.ca-catalog/1` document. Rows are sorted; DER is kept while it is catalog-sized."""
    cas: list[dict[str, Any]] = []
    for row in sorted(catalog._cas.values(), key=lambda item: (item.spki_sha256, item.sha256)):
        cas.append(_ca_row(row))
    logs = [{"log_id": log_id, "url": url} for log_id, url in sorted(catalog._logs.items())]
    return {
        "schema": SCHEMA,
        "written_utc": written_utc,
        "limits": [*LIMITS, *catalog._notes],
        "tool": {"name": "certledger", "version": version, "command": command},
        "logs": logs,
        "entries_read": catalog.entries_read,
        "cas": cas,
    }


def _ca_row(row: _CaAcc) -> dict[str, Any]:
    out: dict[str, Any] = {
        "spki_sha256": row.spki_sha256,
        "sha256": row.sha256,
        "der_bytes": len(row.der),
        "ca": row.ca,
        "psc": row.psc,
        "sightings": [
            {"log_id": log_id, "index": index, "where": where}
            for log_id, index, where in sorted(row.sightings)
        ],
        "issuers": [
            {
                "spki_sha256": spki,
                "kind": kind,
                "showings": [
                    {"log_id": log_id, "index": index} for log_id, index in sorted(showings)
                ],
            }
            for (spki, kind), showings in sorted(row.issuers.items())
        ],
    }
    if len(row.der) <= MAX_DER_BYTES:
        out["der_b64"] = base64.b64encode(row.der).decode("ascii")
    return out


def counts(doc: Mapping[str, Any]) -> dict[str, int]:
    """Unique CAs and issuer edges in a document.

    An edge is one `(certificate, issuer SPKI, kind)`. A showing is one log index where that edge was
    seen. `chain_only_cas` counts certificates whose every sighting is `where=chain`.
    """
    rows = doc.get("cas")
    if not isinstance(rows, list):
        return {
            "cas": 0,
            "spkis": 0,
            "signed_edges": 0,
            "chain_asserted_edges": 0,
            "signed_showings": 0,
            "chain_asserted_showings": 0,
            "chain_only_cas": 0,
        }
    signed = asserted = signed_showings = asserted_showings = chain_only = 0
    spkis: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        spki = row.get("spki_sha256")
        if isinstance(spki, str):
            spkis.add(spki)
        sightings = row.get("sightings")
        if (
            isinstance(sightings, list)
            and sightings
            and all(isinstance(item, dict) and item.get("where") == "chain" for item in sightings)
        ):
            chain_only += 1
        issuers = row.get("issuers")
        if not isinstance(issuers, list):
            continue
        for edge in issuers:
            if not isinstance(edge, dict):
                continue
            showings = edge.get("showings")
            n = len(showings) if isinstance(showings, list) else 0
            if edge.get("kind") == "signed":
                signed += 1
                signed_showings += n
            elif edge.get("kind") == "chain-asserted":
                asserted += 1
                asserted_showings += n
    return {
        "cas": len(rows),
        "spkis": len(spkis),
        "signed_edges": signed,
        "chain_asserted_edges": asserted,
        "signed_showings": signed_showings,
        "chain_asserted_showings": asserted_showings,
        "chain_only_cas": chain_only,
    }


def render(doc: Mapping[str, Any]) -> str:
    """Byte-stable text: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def validate(doc: Any) -> list[str]:
    """Every way `doc` is not a well-formed `certledger.ca-catalog/1`. An empty list means it is.

    Hostile input does not raise. Unknown keys are refused, so a field such as `trusted` cannot ride
    along. Digests and flags are recomputed from `der_b64` whenever the certificate is present.
    """
    if not isinstance(doc, Mapping):
        return [f"document is {type(doc).__name__}, not an object"]
    if doc.get("schema") != SCHEMA:
        return [f"schema is {doc.get('schema')!r}, not {SCHEMA!r}"]
    problems = _unknown("document", doc, _DOC_KEYS)
    if _stamp(doc.get("written_utc")) is None:
        problems.append("written_utc is not YYYY-MM-DDTHH:MM:SSZ")
    problems.extend(_check_limits(doc.get("limits")))
    problems.extend(_check_tool(doc.get("tool")))
    log_ids, log_problems = _check_logs(doc.get("logs"))
    problems.extend(log_problems)
    entries_read = _int(doc.get("entries_read"))
    if entries_read is None:
        problems.append("entries_read is not a non-negative integer")
    cas = doc.get("cas")
    if not isinstance(cas, list):
        return [*problems, "cas is not a list"]
    seen: set[str] = set()
    for index, row in enumerate(cas):
        if not isinstance(row, dict):
            problems.append(f"cas[{index}] is not an object")
            continue
        problems.extend(_check_ca(f"cas[{index}]", row, log_ids, entries_read))
        digest = row.get("sha256")
        if isinstance(digest, str):
            if digest in seen:
                problems.append(f"cas[{index}] repeats certificate {digest}")
            seen.add(digest)
    return problems


def _check_limits(limits: object) -> list[str]:
    if not isinstance(limits, list) or not all(
        isinstance(item, str) and item.strip() for item in limits
    ):
        return ["limits is not a list of non-empty strings"]
    missing = [line for line in LIMITS if line not in limits]
    if missing:
        return ["limits drops a canonical line: " + missing[0][:80]]
    return []


def _check_tool(tool: object) -> list[str]:
    if not isinstance(tool, dict):
        return ["tool is not an object"]
    problems = _unknown("tool", tool, _TOOL_KEYS)
    for name in ("name", "version", "command"):
        if not _text(tool.get(name)):
            problems.append(f"tool.{name} is missing or empty")
    return problems


def _check_logs(logs: object) -> tuple[set[str], list[str]]:
    if not isinstance(logs, list):
        return set(), ["logs is not a list"]
    problems: list[str] = []
    seen: set[str] = set()
    for index, log in enumerate(logs):
        where = f"logs[{index}]"
        if not isinstance(log, dict):
            problems.append(f"{where} is not an object")
            continue
        problems.extend(_unknown(where, log, _LOG_KEYS))
        log_id = log.get("log_id")
        if not _hex(log_id):
            problems.append(f"{where}.log_id is not 64 lowercase hex digits")
            continue
        if log_id in seen:
            problems.append(f"{where}.log_id is listed twice")
        seen.add(str(log_id))
        if not _text(log.get("url")):
            problems.append(f"{where}.url is missing or empty")
    return seen, problems


def _check_ca(
    where: str,
    row: dict[str, Any],
    log_ids: set[str],
    entries_read: int | None,
) -> list[str]:
    problems = _unknown(where, row, _CA_KEYS)
    if not _hex(row.get("spki_sha256")):
        problems.append(f"{where}.spki_sha256 is not 64 lowercase hex digits")
    if not _hex(row.get("sha256")):
        problems.append(f"{where}.sha256 is not 64 lowercase hex digits")
    der_bytes = _int(row.get("der_bytes"))
    if der_bytes is None or der_bytes < 1:
        problems.append(f"{where}.der_bytes is not a positive integer")
    ca_flag, psc_flag = row.get("ca"), row.get("psc")
    if not isinstance(ca_flag, bool) or not isinstance(psc_flag, bool):
        problems.append(f"{where}: ca and psc must be booleans")
    elif not ca_flag and not psc_flag:
        problems.append(f"{where}: neither cA nor a Precertificate Signing Certificate")
    problems.extend(_check_der(where, row, der_bytes))
    seen_at, sighting_problems = _check_sightings(where, row.get("sightings"), log_ids)
    problems.extend(sighting_problems)
    if entries_read is not None and len(seen_at) > entries_read:
        problems.append(
            f"{where}: seen at {len(seen_at)} indices but entries_read is {entries_read}"
        )
    problems.extend(_check_issuers(where, row.get("issuers"), log_ids, seen_at))
    return problems


def _check_der(where: str, row: Mapping[str, Any], der_bytes: int | None) -> list[str]:
    encoded = row.get("der_b64", None)
    present = "der_b64" in row
    if der_bytes is None:
        return []
    if der_bytes > MAX_DER_BYTES:
        if present:
            return [f"{where}: DER over {MAX_DER_BYTES} bytes is hashes only, not der_b64"]
        return []
    if not present:
        return [
            f"{where}: der_bytes {der_bytes} is within the catalog cap, so the DER must be carried"
        ]
    if not isinstance(encoded, str) or len(encoded) > _MAX_B64:
        return [f"{where}.der_b64 is not a string within the size limit"]
    try:
        raw = base64.b64decode(encoded, validate=True)
    except ValueError:
        return [f"{where}.der_b64 is not base64"]
    if len(raw) != der_bytes:
        return [f"{where}.der_bytes {der_bytes} is not the {len(raw)} decoded octets"]
    if hashlib.sha256(raw).hexdigest() != row.get("sha256"):
        return [f"{where}.sha256 does not match the DER"]
    facts = _ca_facts(raw)
    if facts is None:
        return [f"{where}: DER is not a CA or Precertificate Signing Certificate"]
    spki, ca, psc = facts
    problems: list[str] = []
    if spki != row.get("spki_sha256"):
        problems.append(f"{where}.spki_sha256 does not match the DER")
    if ca != row.get("ca") or psc != row.get("psc"):
        problems.append(
            f"{where}: flags ca={row.get('ca')!r} psc={row.get('psc')!r} are not what the DER says "
            f"(ca={ca}, psc={psc})"
        )
    return problems


def _check_sightings(
    where: str, sightings: object, log_ids: set[str]
) -> tuple[set[tuple[str, int]], list[str]]:
    if not isinstance(sightings, list) or not sightings:
        return set(), [f"{where}.sightings is not a non-empty list"]
    problems: list[str] = []
    seen: set[tuple[str, int, str]] = set()
    at: set[tuple[str, int]] = set()
    for index, item in enumerate(sightings):
        spot = f"{where}.sightings[{index}]"
        if not isinstance(item, dict):
            problems.append(f"{spot} is not an object")
            continue
        problems.extend(_unknown(spot, item, _SIGHTING_KEYS))
        log_id, leaf_index, place = item.get("log_id"), item.get("index"), item.get("where")
        if not _hex(log_id) or log_id not in log_ids:
            problems.append(f"{spot}.log_id is not one of the logs listed")
        if _int(leaf_index) is None:
            problems.append(f"{spot}.index is not a non-negative integer")
        if place not in WHERES:
            problems.append(f"{spot}.where {place!r} is not one of {WHERES}")
        if (
            isinstance(log_id, str)
            and isinstance(leaf_index, int)
            and not isinstance(leaf_index, bool)
        ):
            key = (log_id, leaf_index, str(place))
            if key in seen:
                problems.append(f"{spot} repeats a sighting")
            seen.add(key)
            at.add((log_id, leaf_index))
    return at, problems


def _check_issuers(
    where: str,
    issuers: object,
    log_ids: set[str],
    seen_at: set[tuple[str, int]],
) -> list[str]:
    if not isinstance(issuers, list):
        return [f"{where}.issuers is not a list"]
    problems: list[str] = []
    seen: set[tuple[str, str]] = set()
    for index, edge in enumerate(issuers):
        spot = f"{where}.issuers[{index}]"
        if not isinstance(edge, dict):
            problems.append(f"{spot} is not an object")
            continue
        problems.extend(_unknown(spot, edge, _ISSUER_KEYS))
        spki, kind = edge.get("spki_sha256"), edge.get("kind")
        if not _hex(spki):
            problems.append(f"{spot}.spki_sha256 is not 64 lowercase hex digits")
        if kind not in EDGE_KINDS:
            problems.append(f"{spot}.kind {kind!r} is not one of {EDGE_KINDS}")
        if isinstance(spki, str) and isinstance(kind, str):
            key = (spki, kind)
            if key in seen:
                problems.append(f"{spot} repeats issuer {spki} kind {kind}")
            seen.add(key)
        showings = edge.get("showings")
        if not isinstance(showings, list) or not showings:
            problems.append(f"{spot}.showings is not a non-empty list")
            continue
        shown: set[tuple[str, int]] = set()
        for shown_index, showing in enumerate(showings):
            place = f"{spot}.showings[{shown_index}]"
            if not isinstance(showing, dict):
                problems.append(f"{place} is not an object")
                continue
            problems.extend(_unknown(place, showing, _SHOWING_KEYS))
            log_id, leaf_index = showing.get("log_id"), showing.get("index")
            index_value = _int(leaf_index)
            if not _hex(log_id) or log_id not in log_ids:
                problems.append(f"{place}.log_id is not one of the logs listed")
            if index_value is None:
                problems.append(f"{place}.index is not a non-negative integer")
                continue
            if not isinstance(log_id, str):
                continue
            pair = (log_id, index_value)
            if pair in shown:
                problems.append(f"{place} repeats a showing")
            shown.add(pair)
            if pair not in seen_at:
                problems.append(
                    f"{place}: issuer edge at index {leaf_index} but the CA was not seen there"
                )
    return problems


def _unknown(where: str, value: Mapping[str, Any], allowed: frozenset[str]) -> list[str]:
    return [
        f"{where}: unknown key {key!r}" for key in sorted(map(str, value)) if key not in allowed
    ]


def _int(value: object) -> int | None:
    """A non-negative integer, or None. A bool is not a count."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _hex(value: object) -> bool:
    return isinstance(value, str) and _HEX64.fullmatch(value) is not None


def _text(value: object) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _stamp(value: object) -> datetime.datetime | None:
    if not isinstance(value, str) or not _STAMP.fullmatch(value):
        return None
    try:
        return datetime.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=datetime.UTC)
    except ValueError:
        return None
