"""Journal signed tree heads for Chrome's CT fleet, keyed on tree size.

HARVEST-PLAN.md sequencing step 1, the half that was still open after
`ctspy/tools/log_list_journal.py`. Entries can be fetched later. A signed head
cannot: a log that goes away takes every head it never showed us. This tool
polls both arrays of `all_logs_list.json` and keeps one immutable observation
per `(log, tree_size)`:

- `logs` (RFC 6962): `GET <url>/ct/v1/get-sth`, read with
  `SignedTreeHeadV1.from_v1_json`, checked with `ctspy.sth.verify` (ECDSA P-256
  via `ctspy.ecdsa.verify_sha256` over the v1 transcript).
- `tiled_logs` (Static CT): `GET <monitoring_url>/checkpoint`, checked with
  `ctspy.checkpoint.verify_static_log_checkpoint`. Unknown provenance lines,
  including `grease.invalid`, are that function's problem to ignore.

The filename is the tree size, never the head timestamp. Closed and readonly
logs keep signing fresh heads over a dead tree (`BROWSER-POLICY.md` §5); a
journal keyed on the timestamp would call that growth. A later observation of
the same size and the same root is left on disk untouched, even when the
timestamp moved. A later observation of the same size and a *different* root is
not written over the first one — that would destroy the equivocation — and is
stored beside it as `<tree_size>.equivocation.<root>.json`.

HTTP is capture only. Nothing in the TLS handshake, the status code, or a proxy
is authenticity. `signature_verified` is the list-published key check, and it is
null when `--no-verify` skipped it. A failed check is still stored: recording a
signature is not accepting it. The raw response bytes sit beside the record so
a later verifier does not have to trust this file's re-encoding.

There is no mutable index. `<digits>.json` in each log directory is the index.

  python tools/heads_journal.py
  python tools/heads_journal.py --only Sphinx2026h2 --only Sabre2026h2 --only Gouda2026h1
  python tools/heads_journal.py --dir D:\\data\\certledger\\heads --list path\\to\\all_logs_list.json
  python tools/heads_journal.py --no-verify
"""

from __future__ import annotations

import argparse
import base64
import binascii
import datetime
import gzip
import hashlib
import json
import os
import sys
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT))

from ctspy.checkpoint import (  # noqa: E402
    parse_checkpoint,
    parse_note,
    to_sth,
    verify_static_log_checkpoint,
)
from ctspy.ecdsa import EcdsaKey  # noqa: E402
from ctspy.errors import CtspyError  # noqa: E402
from ctspy.loglist import fingerprint, public_key_from_pem, verify_pkcs1_sha256  # noqa: E402
from ctspy.sth import SignedTreeHeadV1  # noqa: E402
from ctspy.sth import verify as verify_sth  # noqa: E402

from certledger.datapath import data_root  # noqa: E402
from certledger.errors import CertLedgerError  # noqa: E402

USER_AGENT = "certledger-heads-journal/0 (monitor capture; read-only GET)"
LIST_BASE = "https://www.gstatic.com/ct/log_list/v3"
ALL_LOGS_NAME = "all_logs_list.json"
RETRIES = 4
MAX_BODY = 1_048_576
SCHEMA = "certledger.heads-journal/1"

# urllib honours HTTPS_PROXY unless the opener is given an empty proxy map.
# A capture redirected through an ambient proxy is somebody else's bytes. TLS
# still uses the platform default so the socket can open; that success is not
# recorded as trust. `signature_verified` is the only authenticity bit.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class HeadUnreadable(Exception):
    """The response is not a head that can be keyed on tree_size."""


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def slugify(description: str) -> str:
    out: list[str] = []
    for ch in description.lower():
        if ch.isalnum():
            out.append(ch)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-") or "log"


def dumps(payload: dict[str, Any]) -> bytes:
    """UTF-8 with `\n` only. The raw response is what a signature covers; this file is the index."""
    return (json.dumps(payload, indent=2, sort_keys=True) + "\n").encode("utf-8")


def fetch(url: str) -> tuple[bytes, str]:
    """GET raw bytes. Retry 429 and 5xx. Do not rewrite what came back.

    `Accept-Encoding: identity` asks for the note or the JSON as stored. A server
    that gzips anyway is decompressed here, because the signature covers the
    note, not the gzip wrapper. The returned encoding is what the wire said.
    """
    last: Exception | None = None
    for attempt in range(RETRIES):
        try:
            request = urllib.request.Request(
                url,
                headers={"User-Agent": USER_AGENT, "Accept-Encoding": "identity"},
            )
            with OPENER.open(request, timeout=45) as response:
                encoding = str(response.headers.get("Content-Encoding") or "identity").lower()
                raw = response.read(MAX_BODY + 1)
            if len(raw) > MAX_BODY:
                raise HeadUnreadable(f"{url} exceeds {MAX_BODY} octets")
            if encoding == "gzip":
                raw = gzip.decompress(raw)
            elif encoding not in {"identity", ""}:
                raise HeadUnreadable(f"Content-Encoding {encoding!r} is not identity or gzip")
            return raw, encoding or "identity"
        except HeadUnreadable:
            raise
        except urllib.error.HTTPError as exc:
            if exc.code == 429 or exc.code in {500, 502, 503, 504}:
                last = exc
                time.sleep(min(60.0, 2.0**attempt) if exc.code == 429 else 1.5 * (attempt + 1))
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError, gzip.BadGzipFile) as exc:
            last = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"{url}: no answer after {RETRIES} attempts ({last})")


def _publish(path: Path, data: bytes) -> bool:
    """Create `path` with exactly `data`. An existing path is left untouched.

    The bytes land in a temporary name first and become `path` only once the
    write has finished, via a hard link that fails if the name is taken. Two
    runs cannot clobber each other, and a crash mid-write does not publish a
    short file under the real name.
    """
    if path.is_file():
        return False
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    tmp.write_bytes(data)
    published = False
    try:
        try:
            os.link(tmp, path)
            published = True
        except FileExistsError:
            return False
        except OSError:
            try:
                fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                return False
            with os.fdopen(fd, "wb") as handle:
                handle.write(data)
            published = True
    finally:
        tmp.unlink(missing_ok=True)
    return published


def _aliases(log: dict[str, Any]) -> set[str]:
    """Match `DigiCert Sphinx2026h2` against the tip name a person actually types."""
    description = str(log["description"])
    operator = str(log["operator"])
    bare = description.replace("'", "").replace('"', "")
    if bare.lower().endswith(" log"):
        bare = bare[: -len(" log")]
    bare = " ".join(bare.split())
    tokens = bare.split()
    tip = tokens[-1] if tokens else bare
    names = {
        description.casefold(),
        bare.casefold(),
        tip.casefold(),
        f"{operator} {tip}".casefold(),
        f"{operator} {bare}".casefold(),
    }
    log_id = str(log.get("log_id") or "")
    if log_id:
        names.add(log_id.casefold())
    return names


def _clean_seal(body: object) -> dict[str, Any] | None:
    if not isinstance(body, dict):
        return None
    seal = body.get("final_tree_head")
    if not isinstance(seal, dict):
        return None
    size, root = seal.get("tree_size"), seal.get("sha256_root_hash")
    if not isinstance(size, int) or isinstance(size, bool) or not isinstance(root, str):
        return None
    return {"tree_size": size, "sha256_root_hash": root}


def _state_of(entry: dict[str, Any]) -> tuple[str, dict[str, Any] | None]:
    declared = entry.get("state") or {}
    if isinstance(declared, dict) and declared:
        name = str(next(iter(declared)))
        body = declared[name]
        return name, _clean_seal(body)
    if isinstance(declared, str) and declared:
        return declared, None
    return "none", None


def normalize(operator: str, kind: str, entry: dict[str, Any]) -> dict[str, Any]:
    state, seal = _state_of(entry)
    log_type = entry.get("log_type")
    mmd = entry.get("mmd")
    return {
        "operator": operator,
        "description": str(entry.get("description") or ""),
        "log_id": str(entry.get("log_id") or ""),
        "key": str(entry.get("key") or ""),
        "kind": kind,
        "state": state,
        "log_type": str(log_type) if log_type else None,
        "mmd": mmd if isinstance(mmd, int) and not isinstance(mmd, bool) else None,
        "url": str(entry.get("url") or "").rstrip("/"),
        "monitoring_url": str(entry.get("monitoring_url") or "").rstrip("/"),
        "submission_url": str(entry.get("submission_url") or "").rstrip("/"),
        "seal": seal,
    }


def assign_slugs(logs: list[dict[str, Any]]) -> None:
    """One directory per log. A repeated description gets a stable log-id suffix."""
    slugs = [slugify(str(log["description"])) for log in logs]
    counts: dict[str, int] = {}
    for slug in slugs:
        counts[slug] = counts.get(slug, 0) + 1
    for log, slug in zip(logs, slugs, strict=True):
        if counts[slug] == 1:
            log["slug"] = slug
            continue
        identity = str(log["log_id"] or log["url"] or log["monitoring_url"] or log["description"])
        log["slug"] = f"{slug}-{hashlib.sha256(identity.encode()).hexdigest()[:8]}"


def fleet_from_document(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Both arrays, in list order. Test logs stay, labelled, because dropping them rewrites history."""
    logs: list[dict[str, Any]] = []
    for operator in document.get("operators") or []:
        if not isinstance(operator, dict):
            continue
        name = str(operator.get("name") or "")
        for kind, key in (("rfc6962", "logs"), ("tiled", "tiled_logs")):
            for entry in operator.get(key) or []:
                if isinstance(entry, dict):
                    logs.append(normalize(name, kind, entry))
    assign_slugs(logs)
    return logs


def select_logs(logs: list[dict[str, Any]], only: list[str] | None) -> list[dict[str, Any]]:
    if not only:
        return logs
    found: list[dict[str, Any]] = []
    missing = set(only)
    for log in logs:
        aliases = _aliases(log)
        hit = next((name for name in only if name.casefold() in aliases), None)
        if hit is None:
            continue
        found.append(log)
        missing.discard(hit)
    if missing:
        raise SystemExit(f"not on the list: {', '.join(sorted(missing))}")
    return found


def fetch_target(log: dict[str, Any]) -> str | None:
    if log["kind"] == "rfc6962":
        return f"{log['url']}/ct/v1/get-sth" if log["url"] else None
    return f"{log['monitoring_url']}/checkpoint" if log["monitoring_url"] else None


def _check_v1(
    head: SignedTreeHeadV1, key_b64: str, *, verify: bool
) -> tuple[bool | None, str | None]:
    """ECDSA over the v1 transcript, against the key the list published. Null when not attempted."""
    if not verify:
        return None, None
    if not key_b64:
        return False, "the log list gives no key"
    try:
        key = EcdsaKey.from_spki(base64.b64decode(key_b64))
        # Refuses a head that declares anything other than sha256/ecdsa, then
        # ctspy.ecdsa.verify_sha256 over the 50-byte transcript.
        verify_sth(head, key)
    except (CtspyError, ValueError, binascii.Error) as exc:
        return False, f"{type(exc).__name__}: {exc}"
    return True, None


def _check_tiled(
    raw: bytes, log: dict[str, Any], *, verify: bool
) -> tuple[bool | None, str | None, int | None]:
    if not verify:
        return None, None, None
    prefix, key_b64 = str(log["submission_url"]), str(log["key"])
    if not prefix or not key_b64:
        return False, "the log list gives no submission_url or key", None
    try:
        _parsed, signature = verify_static_log_checkpoint(raw, prefix, base64.b64decode(key_b64))
    except (CtspyError, ValueError, binascii.Error) as exc:
        return False, f"{type(exc).__name__}: {exc}", None
    return True, None, signature.timestamp


@dataclass(frozen=True, slots=True)
class Observation:
    """One fetched head. `raw` is the response bytes a later verifier must use."""

    kind: str
    operator: str
    description: str
    slug: str
    log_id: str
    log_type: str | None
    state: str
    mmd: int | None
    origin: str
    submission_url: str | None
    monitoring_url: str | None
    fetch_url: str
    fetched_utc: str
    tree_size: int
    timestamp: int | None
    root_hash: bytes
    signature_verified: bool | None
    verification_error: str | None
    content_encoding: str
    raw: bytes
    list_info: dict[str, Any]
    list_seal: dict[str, Any] | None
    log_key_spki: str

    def record(self, *, raw_file: str, equivocation: bool = False) -> dict[str, Any]:
        delta: int | None = None
        seal_root: bool | None = None
        if self.list_seal is not None:
            delta = self.tree_size - int(self.list_seal["tree_size"])
            # Roots are only comparable at the sealed size. A larger tree has a
            # different root by construction; the delta is the disagreement.
            if delta == 0:
                try:
                    published = base64.b64decode(
                        str(self.list_seal["sha256_root_hash"]), validate=True
                    )
                except (binascii.Error, ValueError):
                    published = b""
                if len(published) == 32:
                    seal_root = published == self.root_hash
        body: dict[str, Any] = {
            "schema": SCHEMA,
            "keyed_by": "tree_size",
            "kind": self.kind,
            "operator": self.operator,
            "description": self.description,
            "slug": self.slug,
            "log_id": self.log_id,
            "log_type": self.log_type,
            "state": self.state,
            "mmd": self.mmd,
            "origin": self.origin,
            "submission_url": self.submission_url or None,
            "monitoring_url": self.monitoring_url or None,
            "fetch_url": self.fetch_url,
            "fetched_utc": self.fetched_utc,
            "tree_size": self.tree_size,
            "timestamp": self.timestamp,
            "root_hash_hex": self.root_hash.hex(),
            "signature_verified": self.signature_verified,
            "verification_error": self.verification_error,
            "transport_is_trust": False,
            "content_encoding": self.content_encoding,
            "raw_file": raw_file,
            "raw_octets": len(self.raw),
            "raw_sha256": hashlib.sha256(self.raw).hexdigest(),
            "log_key_spki": self.log_key_spki or None,
            "list": self.list_info,
            "list_seal": self.list_seal,
            "served_minus_seal": delta,
            "seal_root_matches": seal_root,
            "equivocation": equivocation,
        }
        return body


def _observation(
    log: dict[str, Any],
    *,
    fetch_url: str,
    encoding: str,
    raw: bytes,
    origin: str,
    tree_size: int,
    timestamp: int | None,
    root_hash: bytes,
    signature_verified: bool | None,
    verification_error: str | None,
    list_info: dict[str, Any],
) -> Observation:
    return Observation(
        kind=str(log["kind"]),
        operator=str(log["operator"]),
        description=str(log["description"]),
        slug=str(log["slug"]),
        log_id=str(log["log_id"]),
        log_type=log["log_type"],
        state=str(log["state"]),
        mmd=log["mmd"],
        origin=origin,
        submission_url=str(log["submission_url"] or "") or None,
        monitoring_url=str(log["monitoring_url"] or "") or None,
        fetch_url=fetch_url,
        fetched_utc=utc_now(),
        tree_size=tree_size,
        timestamp=timestamp,
        root_hash=root_hash,
        signature_verified=signature_verified,
        verification_error=verification_error,
        content_encoding=encoding,
        raw=raw,
        list_info=list_info,
        list_seal=log["seal"],
        log_key_spki=str(log["key"]),
    )


def read_rfc6962(
    raw: bytes,
    log: dict[str, Any],
    *,
    fetch_url: str,
    encoding: str,
    verify: bool,
    list_info: dict[str, Any],
) -> Observation:
    try:
        payload = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise HeadUnreadable(f"get-sth is not JSON: {exc}") from exc
    if not isinstance(payload, dict):
        raise HeadUnreadable("get-sth JSON is not an object")
    try:
        head = SignedTreeHeadV1.from_v1_json(payload)
    except CtspyError as exc:
        raise HeadUnreadable(f"{type(exc).__name__}: {exc}") from exc
    verified, error = _check_v1(head, str(log["key"]), verify=verify)
    return _observation(
        log,
        fetch_url=fetch_url,
        encoding=encoding,
        raw=raw,
        origin=str(log["url"]),
        tree_size=head.tree_size,
        timestamp=head.timestamp,
        root_hash=head.root_hash,
        signature_verified=verified,
        verification_error=error,
        list_info=list_info,
    )


def _timestamp_from_checkpoint(raw: bytes, origin: str, log_id_b64: str) -> int | None:
    """The timestamp inside the type-0x05 line. A parse, not a verification."""
    if not log_id_b64:
        return None
    try:
        head = to_sth(raw, origin, base64.b64decode(log_id_b64))
    except (CtspyError, ValueError, binascii.Error):
        return None
    return head.timestamp


def read_tiled(
    raw: bytes,
    log: dict[str, Any],
    *,
    fetch_url: str,
    encoding: str,
    verify: bool,
    list_info: dict[str, Any],
) -> Observation:
    try:
        note = parse_note(raw)
        parsed = parse_checkpoint(note.text)
    except CtspyError as exc:
        raise HeadUnreadable(f"{type(exc).__name__}: {exc}") from exc
    verified, error, timestamp = _check_tiled(raw, log, verify=verify)
    if timestamp is None:
        timestamp = _timestamp_from_checkpoint(raw, parsed.origin, str(log["log_id"]))
    return _observation(
        log,
        fetch_url=fetch_url,
        encoding=encoding,
        raw=raw,
        origin=parsed.origin,
        tree_size=parsed.size,
        timestamp=timestamp,
        root_hash=parsed.root_hash,
        signature_verified=verified,
        verification_error=error,
        list_info=list_info,
    )


@dataclass(frozen=True, slots=True)
class Placement:
    status: str
    path: Path
    kept_timestamp: int | None = None


def _same_log(existing: dict[str, Any], obs: Observation) -> bool:
    have = str(existing.get("log_id") or "")
    if obs.log_id and have:
        return have == obs.log_id
    return str(existing.get("origin") or "") == obs.origin


def _read_record(path: Path) -> dict[str, Any] | None:
    try:
        loaded = json.loads(path.read_bytes())
    except (OSError, json.JSONDecodeError):
        return None
    if not isinstance(loaded, dict):
        return None
    return loaded


def _write_pair(
    directory: Path, stem: str, obs: Observation, *, equivocation: bool
) -> Placement | None:
    """Publish raw then the record. None when the record name was already taken."""
    raw_name = f"{stem}.raw"
    record = obs.record(raw_file=raw_name, equivocation=equivocation)
    if equivocation:
        record["conflicts_with"] = f"{obs.tree_size}.json"
    raw_path = directory / raw_name
    json_path = directory / f"{stem}.json"
    if not _publish(raw_path, obs.raw):
        try:
            same = raw_path.read_bytes() == obs.raw
        except OSError:
            same = False
        if not same:
            return None
    if not _publish(json_path, dumps(record)):
        return None
    return Placement("equivocation" if equivocation else "wrote", json_path, obs.timestamp)


def _equivocation(directory: Path, obs: Observation) -> Placement:
    stem = f"{obs.tree_size}.equivocation.{obs.root_hash.hex()[:16]}"
    json_path = directory / f"{stem}.json"
    if json_path.is_file():
        existing = _read_record(json_path)
        kept = existing.get("timestamp") if existing else None
        return Placement(
            "equivocation_kept",
            json_path,
            kept if isinstance(kept, int) else None,
        )
    placed = _write_pair(directory, stem, obs, equivocation=True)
    if placed is None:
        return Placement("blocked", json_path)
    return placed


def place(directory: Path, obs: Observation) -> Placement:
    """Keep the first record for this tree size. A new size is a new file; a new root is a sibling."""
    directory.mkdir(parents=True, exist_ok=True)
    primary = directory / f"{obs.tree_size}.json"
    if not primary.is_file():
        placed = _write_pair(directory, str(obs.tree_size), obs, equivocation=False)
        if placed is not None:
            return placed
        if not primary.is_file():
            # The raw name was taken by different bytes and no record exists yet.
            return _equivocation(directory, obs)
    existing = _read_record(primary)
    if existing is None or not _same_log(existing, obs):
        return Placement("blocked", primary)
    old_root = str(existing.get("root_hash_hex") or "")
    kept = existing.get("timestamp")
    kept_timestamp = kept if isinstance(kept, int) else None
    if old_root.lower() != obs.root_hash.hex():
        sibling = _equivocation(directory, obs)
        if sibling.status == "blocked":
            return sibling
        return sibling
    return Placement("unchanged", primary, kept_timestamp)


def _verify_list_bytes(body: bytes, signature: bytes, pem: bytes) -> tuple[bool, str]:
    text = pem.decode("ascii")
    modulus, exponent = public_key_from_pem(text)
    return verify_pkcs1_sha256(body, signature, modulus, exponent), fingerprint(text)


def verify_list_file(path: Path, body: bytes) -> tuple[bool | None, str | None]:
    """Check the journaled list against the signature stored beside it. None when the pair is absent."""
    sig_path = path.with_suffix(".sig")
    pem_path = path.parent / "log_list_pubkey.pem"
    if not sig_path.is_file() or not pem_path.is_file():
        return None, None
    try:
        return _verify_list_bytes(body, sig_path.read_bytes(), pem_path.read_bytes())
    except (CtspyError, UnicodeError, ValueError) as exc:
        print(f"list signature at {path} could not be checked: {exc}", flush=True)
        return False, None


def find_journal_list() -> Path | None:
    """The newest `journal/<stamp>/all_logs_list.json` under CERTLEDGER_DATA, if any."""
    try:
        root = data_root()
    except CertLedgerError:
        return None
    journal = root / "journal"
    if not journal.is_dir():
        return None
    found = sorted(path for path in journal.glob("*/all_logs_list.json") if path.is_file())
    return found[-1] if found else None


def load_list(explicit: Path | None) -> tuple[dict[str, Any], dict[str, Any]]:
    """Prefer a journal snapshot. Fetch only when there is nothing local to prefer."""
    if explicit is not None:
        body = explicit.read_bytes()
        verified, finger = verify_list_file(explicit, body)
        source = str(explicit)
    else:
        journaled = find_journal_list()
        if journaled is not None:
            body = journaled.read_bytes()
            verified, finger = verify_list_file(journaled, body)
            source = str(journaled)
        else:
            body, verified, finger, source = _fetch_list()
    document = json.loads(body)
    if not isinstance(document, dict):
        raise SystemExit(f"{source} is not a log-list object")
    info = {
        "source": source,
        "sha256": hashlib.sha256(body).hexdigest(),
        "signature_verified": verified,
        "key_fingerprint_der": finger,
        "version": document.get("version"),
        "log_list_timestamp": document.get("log_list_timestamp"),
    }
    return document, info


def _fetch_list() -> tuple[bytes, bool | None, str | None, str]:
    url = f"{LIST_BASE}/{ALL_LOGS_NAME}"
    body, _encoding = fetch(url)
    verified: bool | None = None
    finger: str | None = None
    try:
        signature, _ = fetch(f"{LIST_BASE}/{ALL_LOGS_NAME.replace('.json', '.sig')}")
        pem, _ = fetch(f"{LIST_BASE}/log_list_pubkey.pem")
        verified, finger = _verify_list_bytes(body, signature, pem)
    except (
        OSError,
        urllib.error.URLError,
        TimeoutError,
        CtspyError,
        UnicodeError,
        ValueError,
    ) as exc:
        print(f"fetched {url} but its signature was not checked: {exc}", flush=True)
    return body, verified, finger, url


def _say(slug: str, message: str) -> None:
    print(f"[{slug}] {message}", flush=True)


def _verified_word(value: bool | None) -> str:
    if value is True:
        return "yes"
    if value is False:
        return "NO"
    return "skipped"


def capture_one(
    log: dict[str, Any], directory: Path, list_info: dict[str, Any], *, verify: bool
) -> str:
    slug = str(log["slug"])
    url = fetch_target(log)
    if url is None:
        which = "url" if log["kind"] == "rfc6962" else "monitoring_url"
        _say(slug, f"no {which} on the list")
        return "unreachable"
    try:
        raw, encoding = fetch(url)
    except HeadUnreadable as exc:
        _say(slug, f"unparsed {url}: {exc}")
        return "unparsed"
    except Exception as exc:
        _say(slug, f"unreachable {url}: {type(exc).__name__}: {exc}")
        return "unreachable"
    try:
        if log["kind"] == "rfc6962":
            obs = read_rfc6962(
                raw, log, fetch_url=url, encoding=encoding, verify=verify, list_info=list_info
            )
        else:
            obs = read_tiled(
                raw, log, fetch_url=url, encoding=encoding, verify=verify, list_info=list_info
            )
    except HeadUnreadable as exc:
        _say(slug, f"unparsed {url}: {exc}")
        return "unparsed"
    placed = place(directory / slug, obs)
    return _report(obs, placed)


def _report(obs: Observation, placed: Placement) -> str:
    verified = _verified_word(obs.signature_verified)
    seal = ""
    if obs.list_seal is not None:
        delta = obs.tree_size - int(obs.list_seal["tree_size"])
        if delta != 0:
            seal = f" seal_delta={delta:+d}"
    if placed.status == "wrote":
        _say(
            obs.slug,
            f"wrote tree_size={obs.tree_size} kind={obs.kind} verified={verified} "
            f"timestamp={obs.timestamp}{seal}",
        )
        if obs.verification_error:
            _say(obs.slug, f"  {obs.verification_error}")
        return "unverified" if obs.signature_verified is False else "wrote"
    if placed.status == "unchanged":
        moved = ""
        if placed.kept_timestamp is not None and placed.kept_timestamp != obs.timestamp:
            moved = f" (re-signed {placed.kept_timestamp} -> {obs.timestamp}; kept the first)"
        _say(obs.slug, f"unchanged tree_size={obs.tree_size}{moved}{seal}")
        return "unchanged"
    if placed.status in {"equivocation", "equivocation_kept"}:
        _say(
            obs.slug,
            f"EQUIVOCATION tree_size={obs.tree_size} root={obs.root_hash.hex()[:16]} "
            f"status={placed.status}; original kept",
        )
        return "equivocation" if placed.status == "equivocation" else "unchanged"
    _say(obs.slug, f"blocked tree_size={obs.tree_size}; existing record left untouched")
    return "blocked"


def _tally(statuses: list[str]) -> dict[str, int]:
    counts = {
        "wrote": 0,
        "unchanged": 0,
        "unverified": 0,
        "unreachable": 0,
        "unparsed": 0,
        "equivocation": 0,
        "blocked": 0,
    }
    for status in statuses:
        counts[status] = counts.get(status, 0) + 1
    return counts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument(
        "--dir",
        help="heads directory (default: CERTLEDGER_DATA/heads)",
    )
    parser.add_argument(
        "--list",
        help="path to all_logs_list.json (default: newest CERTLEDGER_DATA/journal snapshot, else fetch)",
    )
    parser.add_argument(
        "--only",
        action="append",
        default=None,
        help="tip name, description, or log_id to journal (repeatable; default: the whole fleet)",
    )
    parser.add_argument(
        "--verify",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="check each head against the list-published key (default on)",
    )
    args = parser.parse_args(argv)

    heads = Path(args.dir) if args.dir else data_root(ensure=True) / "heads"
    explicit = Path(args.list) if args.list else None
    if explicit is not None and not explicit.is_file():
        raise SystemExit(f"no list at {explicit}")

    document, info = load_list(explicit)
    logs = select_logs(fleet_from_document(document), args.only)
    kinds: dict[str, int] = {}
    for log in logs:
        kinds[str(log["kind"])] = kinds.get(str(log["kind"]), 0) + 1
    listed = _verified_word(info["signature_verified"])
    print(
        f"list v{info['version']} signature={listed} logs={len(logs)} {kinds}",
        flush=True,
    )
    print(f"source {info['source']}", flush=True)
    print(f"heads {heads}", flush=True)
    if info["signature_verified"] is False:
        print(
            "list signature FAILED; heads below were checked against this document anyway",
            flush=True,
        )

    statuses = [capture_one(log, heads, info, verify=args.verify) for log in logs]
    counts = _tally(statuses)
    # `unverified` is a file that was stored; the signature check failed. It is not a `wrote`.
    stored = counts["wrote"] + counts["unverified"] + counts["equivocation"]
    print(
        "result "
        f"stored={stored} verified={counts['wrote']} unverified={counts['unverified']} "
        f"unchanged={counts['unchanged']} unreachable={counts['unreachable']} "
        f"unparsed={counts['unparsed']} equivocation={counts['equivocation']} "
        f"blocked={counts['blocked']}",
        flush=True,
    )
    trouble = (
        info["signature_verified"] is False
        or counts["unverified"]
        or counts["unparsed"]
        or counts["equivocation"]
        or counts["blocked"]
    )
    return 1 if trouble else 0


if __name__ == "__main__":
    raise SystemExit(main())
