"""Collect get-roots and get-anchors from every log on Chrome's list.

RFC 6962 §4.7 and RFC 9162 §5.7. The bodies are stored as captured, then each
certificate array is framed with `ctspy.anchors.parse_anchor_list`. RFC 9162 §5.7
states that this data is not signed, and get-roots has no signature field, so every
record says `unsigned`. A TLS handshake that completed is how the bytes arrived.
It is not a reason to treat the list as authentic.

  python tools/collect_anchors.py
  python tools/collect_anchors.py --only "Google Argon2026h2" --jobs 4
  python tools/collect_anchors.py --dir D:\\data\\certledger\\anchors

The log list is the newest journal snapshot `heads_journal.load_list` already
verified, unless `--list` names another file. Each log gets its own directory.
The raw body sits beside the decoded certificates so a later read does not have
to trust this tool's re-encoding.
"""

from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import sys
import threading
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT.parent))
sys.path.insert(0, str(ROOT))

import heads_journal  # noqa: E402
from ctspy.anchors import AnchorFormatError, AnchorList, parse_anchor_list  # noqa: E402

from certledger.anchorlist import anchor_targets  # noqa: E402
from certledger.datapath import data_root  # noqa: E402
from certledger.errors import CertLedgerError  # noqa: E402

USER_AGENT = "certledger-collect-anchors/0 (monitor capture; read-only GET)"
SCHEMA = "certledger.anchor-capture/1"
MAX_BODY = 16 * 1024 * 1024
_thread_local = threading.local()
_print_lock = threading.Lock()


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is a different resource. Record the status; do not follow it."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002
        return None


def _opener() -> urllib.request.OpenerDirector:
    opener = getattr(_thread_local, "opener", None)
    if opener is None:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _RefuseRedirect(),
        )
        _thread_local.opener = opener
    return opener


def fetch_once(url: str, *, timeout: float) -> tuple[int | None, bytes, str | None]:
    """One GET. Returns `(status, body, error)`. A redirect is an error, not a body."""
    request = urllib.request.Request(
        url,
        headers={
            "User-Agent": USER_AGENT,
            "Accept": "application/json",
            "Accept-Encoding": "identity",
        },
        method="GET",
    )
    try:
        with _opener().open(request, timeout=timeout) as response:
            status = getattr(response, "status", None)
            body = response.read(MAX_BODY + 1)
    except urllib.error.HTTPError as exc:
        body = exc.read(MAX_BODY + 1)
        return exc.code, body[:MAX_BODY], None if len(body) <= MAX_BODY else "body exceeds the cap"
    except urllib.error.URLError as exc:
        return None, b"", str(exc.reason)
    except (TimeoutError, OSError) as exc:
        return None, b"", str(exc)
    if len(body) > MAX_BODY:
        return status, body[:MAX_BODY], "body exceeds the cap"
    return status, body, None


def _stamp() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stem(endpoint: str, url: str) -> str:
    return f"{endpoint}-{hashlib.sha256(url.encode()).hexdigest()[:10]}"


def write_capture(
    directory: Path,
    *,
    log: dict[str, Any],
    endpoint: str,
    url: str,
    status: int | None,
    body: bytes,
    error: str | None,
    parsed: AnchorList | None,
) -> dict[str, Any]:
    directory.mkdir(parents=True, exist_ok=True)
    stem = _stem(endpoint, url)
    (directory / f"{stem}.bin").write_bytes(body)
    hashes: list[str] = []
    if parsed is not None:
        certs = directory / stem
        certs.mkdir(exist_ok=True)
        for der in parsed.certificates:
            digest = hashlib.sha256(der).hexdigest()
            hashes.append(digest)
            target = certs / f"{digest}.der"
            if not target.exists():
                target.write_bytes(der)
    record = {
        "schema": SCHEMA,
        "captured_utc": _stamp(),
        "slug": log["slug"],
        "description": log["description"],
        "operator": log["operator"],
        "log_id": log["log_id"],
        "kind": log["kind"],
        "state": log["state"],
        "endpoint": endpoint,
        "url": url,
        "http_status": status,
        "unsigned": True,
        "authenticity": "none",
        "limits": [
            "RFC 9162 section 5.7 states that get-anchors is not signed",
            "get-roots carries no signature field",
            "a completed TLS handshake is not authenticity",
            "this is the list the log published, not a chain stored with an entry",
        ],
        "max_chain_length": None if parsed is None else parsed.max_chain_length,
        "certificate_count": len(hashes),
        "certificate_sha256": hashes,
        "error": error,
    }
    (directory / f"{stem}.json").write_text(
        json.dumps(record, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return record


def capture_target(
    log: dict[str, Any], endpoint: str, url: str, directory: Path, *, timeout: float
) -> dict[str, Any]:
    status, body, error = fetch_once(url, timeout=timeout)
    parsed: AnchorList | None = None
    if error is None and status == 200 and body:
        try:
            parsed = parse_anchor_list(body)
        except AnchorFormatError as exc:
            error = str(exc)
    elif error is None and status != 200:
        error = f"HTTP {status}"
    record = write_capture(
        directory,
        log=log,
        endpoint=endpoint,
        url=url,
        status=status,
        body=body,
        error=error,
        parsed=parsed,
    )
    count = record["certificate_count"]
    detail = f"{count} certificates" if parsed is not None else (error or "empty")
    with _print_lock:
        print(f"[{log['slug']}] {status} {endpoint} {detail}", flush=True)
    return record


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--list", type=Path, default=None, help="a log-list JSON file")
    parser.add_argument("--dir", type=Path, default=None, help="output directory")
    parser.add_argument("--only", action="append", default=None, help="description substring")
    parser.add_argument("--jobs", type=int, default=12)
    parser.add_argument("--timeout", type=float, default=12.0)
    args = parser.parse_args(argv)
    if args.jobs < 1:
        raise SystemExit("--jobs must be at least 1")
    try:
        out = args.dir if args.dir is not None else data_root() / "anchors"
    except CertLedgerError as exc:
        raise SystemExit(str(exc)) from exc
    document, info = heads_journal.load_list(args.list)
    logs = heads_journal.select_logs(heads_journal.fleet_from_document(document), args.only)
    out.mkdir(parents=True, exist_ok=True)
    work: list[tuple[dict[str, Any], str, str]] = []
    for log in logs:
        for endpoint, url in anchor_targets(log):
            work.append((log, endpoint, url))
    print(
        f"list {info['source']} signature_verified={info['signature_verified']} "
        f"logs={len(logs)} requests={len(work)} -> {out}",
        flush=True,
    )
    records: list[dict[str, Any]] = []
    with ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [
            pool.submit(
                capture_target,
                log,
                endpoint,
                url,
                out / str(log["slug"]),
                timeout=args.timeout,
            )
            for log, endpoint, url in work
        ]
        for future in as_completed(futures):
            records.append(future.result())
    records.sort(key=lambda row: (str(row["slug"]), str(row["endpoint"]), str(row["url"])))
    served = [row for row in records if row["certificate_count"]]
    summary = {
        "schema": "certledger.anchor-capture-index/1",
        "captured_utc": _stamp(),
        "list": info,
        "requests": len(records),
        "lists_with_certificates": len(served),
        "certificates": sum(int(row["certificate_count"]) for row in records),
        "unsigned": True,
        "captures": records,
    }
    (out / "index.json").write_text(
        json.dumps(summary, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(
        f"done requests={len(records)} lists_with_certificates={len(served)} "
        f"certificates={summary['certificates']}",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
