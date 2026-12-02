"""Fetch issuer certificates named by already-downloaded Static CT data tiles.

Companion to `preserve_tiles.py`. For each capture under
`CERTLEDGER_DATA/entries/<slug>/` whose `cursor.json` is
`certledger.preserve-tiles-cursor/1` and that has a `tiles/` directory, parse
the local `tile/data` files, collect unique `TileLeaf.chain` fingerprints, and
GET any issuer not already stored at `entries/<slug>/issuers/<fingerprint>.der`.

The manifest counts only tiles that parsed. A tile the downloader has not
written yet is absent from those counts; it is not an empty tile and it is not
a claim that the log's issuer set is complete.

  python tools/preserve_issuers.py --log Gouda2026h1
  python tools/preserve_issuers.py --jobs 3 --max-issuers 500 --delay 0.05
"""

from __future__ import annotations

import argparse
import asyncio
import datetime
import hashlib
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT))

from ctspy.errors import CtspyError, VerificationError  # noqa: E402
from ctspy.issuers import fetch_issuer  # noqa: E402
from ctspy.tiles import FULL_WIDTH, TiledLog, TileNotFoundError, parse_data_tile  # noqa: E402
from ctspy.transcript import TranscriptError  # noqa: E402

from certledger.datapath import data_root  # noqa: E402

USER_AGENT = "certledger-preserve-issuers/0 (monitor capture; read-only GET)"
CURSOR_SCHEMA = "certledger.preserve-tiles-cursor/1"
MANIFEST_SCHEMA = "certledger.preserve-issuers-manifest/1"
MAX_ISSUER_BODY = 1 << 20
_TILE_NAME = re.compile(r"^tile-data-(\d{8})(?:\.p(\d+))?\.bin$")
_FINGERPRINT = re.compile(r"[0-9a-f]{64}")
_NOTE = (
    "Counts cover parsed local tiles only. Tiles the downloader has not written "
    "are not included and are not claimed empty or issuer-free."
)

_thread_local = threading.local()


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


class _RefuseRedirect(urllib.request.HTTPRedirectHandler):
    """Static CT clients must not follow a redirect onto a different body."""

    def http_error_302(self, req, fp, code, msg, headers):
        try:
            fp.read(MAX_ISSUER_BODY + 1)
        finally:
            fp.close()
        raise urllib.error.HTTPError(req.full_url, code, f"redirect refused ({msg})", headers, None)

    http_error_301 = http_error_303 = http_error_307 = http_error_308 = http_error_302


def _opener() -> urllib.request.OpenerDirector:
    """One opener per thread. An empty ProxyHandler does not read HTTPS_PROXY."""
    opener = getattr(_thread_local, "opener", None)
    if opener is None:
        opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}),
            _RefuseRedirect(),
        )
        _thread_local.opener = opener
    return opener


def get_bytes(url: str, *, retries: int = 5) -> bytes:
    """GET the full body. 404 and redirects are not retried; 429 and 5xx are."""
    last: Exception | None = None
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/pkix-cert",
        "Accept-Encoding": "identity",
    }
    for attempt in range(retries):
        try:
            request = urllib.request.Request(url, headers=headers)
            with _opener().open(request, timeout=60) as response:
                encoding = response.headers.get("Content-Encoding")
                if encoding and encoding.strip().lower() != "identity":
                    response.read(MAX_ISSUER_BODY + 1)
                    raise RuntimeError(
                        f"{url}: Content-Encoding {encoding!r} after Accept-Encoding identity"
                    )
                declared = response.headers.get("Content-Length")
                body = response.read(MAX_ISSUER_BODY + 1)
                if len(body) > MAX_ISSUER_BODY:
                    raise RuntimeError(f"{url}: body exceeds {MAX_ISSUER_BODY} bytes")
                if declared is not None:
                    try:
                        expected = int(declared)
                    except ValueError as exc:
                        raise RuntimeError(f"{url}: Content-Length {declared!r}") from exc
                    if expected != len(body):
                        raise RuntimeError(
                            f"{url}: Content-Length {declared} but read {len(body)} bytes"
                        )
                return body
        except urllib.error.HTTPError as exc:
            if exc.code in {404, 301, 302, 303, 307, 308}:
                raise
            if exc.code == 429:
                time.sleep(min(60.0, 2.0**attempt))
                last = exc
                continue
            if exc.code in {500, 502, 503, 504}:
                time.sleep(1.5 * (attempt + 1))
                last = exc
                continue
            raise
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            last = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"{url}: no answer after {retries} attempts ({last})")


def fetch_issuer_bytes(monitoring: str, fingerprint: str) -> bytes:
    """Checked DER for `fingerprint`, or the error `ctspy.issuers.fetch_issuer` raises."""
    log = TiledLog([monitoring])

    async def get(url: str) -> bytes:
        try:
            return get_bytes(url)
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                raise TileNotFoundError(f"{url}: HTTP 404") from exc
            raise

    return asyncio.run(fetch_issuer(log, fingerprint, get=get))


def read_json(path: Path) -> dict | None:
    """Read a JSON object, retrying once in case a writer is replacing the file."""
    last: Exception | None = None
    for attempt in range(2):
        try:
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            last = exc
            if attempt == 0:
                time.sleep(0.05)
            continue
        if isinstance(document, dict):
            return document
        return None
    print(f"{path}: unreadable ({last}); skipping", flush=True)
    return None


def atomic_write(path: Path, payload: bytes) -> None:
    """Publish `payload` only after it is fully written, via a same-directory replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    with temporary.open("wb") as handle:
        handle.write(payload)
        handle.flush()
        os.fsync(handle.fileno())
    temporary.replace(path)


def atomic_json(path: Path, document: dict) -> None:
    atomic_write(path, (json.dumps(document, indent=2) + "\n").encode("utf-8"))


def label_of(cursor: dict, slug: str) -> str:
    description = str(cursor.get("description") or slug)
    bare = description.replace("'", "").replace('"', "")
    if bare.lower().endswith(" log"):
        bare = bare[: -len(" log")]
    parts = bare.split()
    return parts[-1] if parts else slug


def aliases_of(cursor: dict, slug: str) -> set[str]:
    description = str(cursor.get("description") or "")
    bare = description.replace("'", "").replace('"', "")
    if bare.lower().endswith(" log"):
        bare = bare[: -len(" log")]
    bare = " ".join(bare.split())
    parts = bare.split()
    tip = parts[-1] if parts else bare
    return {description.casefold(), bare.casefold(), tip.casefold(), slug.casefold()}


class Capture:
    def __init__(self, slug: str, directory: Path, cursor: dict) -> None:
        self.slug = slug
        self.directory = directory
        self.cursor = cursor

    @property
    def label(self) -> str:
        return label_of(self.cursor, self.slug)


def discover(root: Path) -> list[Capture]:
    entries = root / "entries"
    if not entries.is_dir():
        raise SystemExit(f"no entries directory under {root}")
    found: list[Capture] = []
    for child in sorted(entries.iterdir(), key=lambda path: path.name):
        if not child.is_dir():
            continue
        cursor_path = child / "cursor.json"
        tiles = child / "tiles"
        if not cursor_path.is_file() or not tiles.is_dir():
            continue
        cursor = read_json(cursor_path)
        if cursor is None or cursor.get("schema") != CURSOR_SCHEMA:
            continue
        found.append(Capture(child.name, child, cursor))
    return found


def select(captures: list[Capture], names: list[str] | None) -> list[Capture]:
    if not names:
        return captures
    chosen: list[Capture] = []
    seen: set[str] = set()
    for name in names:
        hits = [
            capture
            for capture in captures
            if name.casefold() in aliases_of(capture.cursor, capture.slug)
        ]
        if not hits:
            available = ", ".join(capture.label for capture in captures) or "(none)"
            raise SystemExit(f"no preserved tiled log matches {name!r}. Have: {available}")
        for capture in hits:
            if capture.slug not in seen:
                chosen.append(capture)
                seen.add(capture.slug)
    return chosen


def _parse_tile(path: Path) -> tuple:
    """Parse `path`, reading twice when the first snapshot is a half-written tile."""
    last: Exception | None = None
    for attempt in range(2):
        try:
            return parse_data_tile(path.read_bytes())
        except (OSError, CtspyError, ValueError) as exc:
            last = exc
            if attempt == 0:
                time.sleep(0.1)
    assert last is not None
    raise last


def collect_fingerprints(
    tiles_dir: Path, *, say
) -> tuple[list[str], list[dict], set[int], int, int]:
    """Fingerprints, parse failures, parsed indexes, files seen, files parsed."""
    files = sorted(
        (path for path in tiles_dir.iterdir() if path.is_file() and _TILE_NAME.match(path.name)),
        key=lambda path: path.name,
    )
    seen: set[str] = set()
    failures: list[dict] = []
    parsed_indexes: set[int] = set()
    parsed_files = 0
    for number, path in enumerate(files, start=1):
        match = _TILE_NAME.match(path.name)
        if match is None:
            continue
        try:
            leaves = _parse_tile(path)
        except (OSError, CtspyError, ValueError) as exc:
            failures.append({"tile": path.name, "error": str(exc)})
            continue
        parsed_files += 1
        parsed_indexes.add(int(match.group(1)))
        for leaf in leaves:
            for fingerprint in leaf.chain:
                seen.add(fingerprint.hex())
        if number == 1 or number % 40 == 0:
            say(f"parsed {number}/{len(files)} tiles, {len(seen)} fingerprints")
    return sorted(seen), failures, parsed_indexes, len(files), parsed_files


def stored_matches(path: Path, fingerprint: str) -> bool:
    if not path.is_file():
        return False
    try:
        body = path.read_bytes()
    except OSError:
        return False
    return hashlib.sha256(body).digest() == bytes.fromhex(fingerprint)


def checkpoint_tile_count(cursor: dict) -> int | None:
    checkpoint = cursor.get("checkpoint")
    if not isinstance(checkpoint, dict):
        return None
    size = checkpoint.get("tree_size")
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        return None
    full, partial = divmod(size, FULL_WIDTH)
    return full + (1 if partial else 0)


def run_log(capture: Capture, *, max_issuers: int, delay: float) -> dict:
    tag = capture.label

    def say(message: str) -> None:
        print(f"[{tag}] {message}", flush=True)

    monitoring = str(capture.cursor.get("monitoring_url") or "").rstrip("/")
    if not monitoring.startswith("https://"):
        raise RuntimeError(f"{capture.slug}: cursor has no https monitoring_url")

    issuers_dir = capture.directory / "issuers"
    fingerprints, failures, parsed_indexes, tiles_on_disk, tiles_parsed = collect_fingerprints(
        capture.directory / "tiles", say=say
    )
    already: list[str] = []
    pending: list[str] = []
    for fingerprint in fingerprints:
        if not _FINGERPRINT.fullmatch(fingerprint):
            failures.append({"tile": "(chain)", "error": f"bad fingerprint {fingerprint!r}"})
            continue
        if stored_matches(issuers_dir / f"{fingerprint}.der", fingerprint):
            already.append(fingerprint)
        else:
            pending.append(fingerprint)

    expected = checkpoint_tile_count(capture.cursor)
    covers = (
        expected is not None
        and expected > 0
        and not failures
        and parsed_indexes == set(range(expected))
    )
    say(
        f"tiles={tiles_on_disk} parsed={tiles_parsed} "
        f"parse_failures={len(failures)} fingerprints={len(fingerprints)} "
        f"stored={len(already)} to_fetch={len(pending)} "
        f"checkpoint_tiles={expected} covers_checkpoint={covers}"
    )

    fetched = 0
    bytes_written = 0
    missing: list[str] = []
    rejected: list[dict] = []
    stopped: str | None = None
    attempted = 0
    for fingerprint in pending:
        if attempted >= max_issuers:
            break
        if attempted and delay:
            time.sleep(delay)
        attempted += 1
        try:
            body = fetch_issuer_bytes(monitoring, fingerprint)
        except TileNotFoundError:
            missing.append(fingerprint)
            say(f"missing {fingerprint}")
            continue
        except (TranscriptError, VerificationError) as exc:
            rejected.append({"fingerprint": fingerprint, "error": str(exc)})
            say(f"rejected {fingerprint}: {exc}")
            continue
        except urllib.error.HTTPError as exc:
            if exc.code in {301, 302, 303, 307, 308}:
                rejected.append({"fingerprint": fingerprint, "error": str(exc)})
                say(f"rejected {fingerprint}: {exc}")
                continue
            stopped = str(exc)
            attempted -= 1
            say(f"stopped after {fetched} fetched: {exc}")
            break
        except (urllib.error.URLError, RuntimeError, OSError, TimeoutError) as exc:
            stopped = str(exc)
            attempted -= 1
            say(f"stopped after {fetched} fetched: {exc}")
            break
        atomic_write(issuers_dir / f"{fingerprint}.der", body)
        fetched += 1
        bytes_written += len(body)
        if fetched == 1 or fetched % 10 == 0:
            say(f"fetched {fetched} ({fingerprint[:12]}... {len(body)} bytes)")

    not_attempted = len(pending) - attempted
    shown_failures = failures[:32]
    manifest = {
        "schema": MANIFEST_SCHEMA,
        "description": capture.cursor.get("description"),
        "slug": capture.slug,
        "monitoring_url": monitoring,
        "log_id": capture.cursor.get("log_id"),
        "tiles_on_disk": tiles_on_disk,
        "tiles_parsed": tiles_parsed,
        "parse_failure_count": len(failures),
        "parse_failures": shown_failures,
        "cursor_next_tile": capture.cursor.get("next_tile"),
        "checkpoint_tree_size": (capture.cursor.get("checkpoint") or {}).get("tree_size")
        if isinstance(capture.cursor.get("checkpoint"), dict)
        else None,
        "checkpoint_tile_count": expected,
        "tiles_cover_checkpoint": covers,
        "note": _NOTE,
        "fingerprints_seen": len(fingerprints),
        "already_stored": len(already),
        "fetched": fetched,
        "not_attempted": not_attempted,
        "missing": missing,
        "rejected": rejected,
        "stopped": stopped,
        "bytes_written": bytes_written,
        "fetched_utc": utc_now(),
    }
    atomic_json(issuers_dir / "manifest.json", manifest)
    say(
        f"done fetched={fetched} already_stored={len(already)} missing={len(missing)} "
        f"rejected={len(rejected)} not_attempted={not_attempted} "
        f"parse_failures={len(failures)} bytes={bytes_written}"
    )
    return manifest


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--log",
        action="append",
        dest="logs",
        help="tip name, description, or entries slug; repeatable (default: every tiled capture)",
    )
    parser.add_argument("--jobs", type=int, default=1, help="logs to fetch at once (default: 1)")
    parser.add_argument(
        "--max-issuers",
        type=int,
        default=2000,
        help="maximum issuer GETs per log this run (default: 2000); files already stored do not count",
    )
    parser.add_argument(
        "--delay",
        type=float,
        default=0.02,
        help="seconds to wait between issuer GETs on one log (default: 0.02)",
    )
    args = parser.parse_args(argv)
    if args.jobs < 1:
        raise SystemExit("--jobs must be >= 1")
    if args.max_issuers < 0:
        raise SystemExit("--max-issuers must be >= 0")
    if args.delay < 0:
        raise SystemExit("--delay must be >= 0")

    root = data_root(ensure=False)
    captures = select(discover(root), args.logs)
    if not captures:
        print(f"CERTLEDGER_DATA={root} no tiled captures with a tiles/ directory", flush=True)
        return 0
    print(
        f"CERTLEDGER_DATA={root} jobs={min(args.jobs, len(captures))} "
        f"logs={', '.join(capture.slug for capture in captures)}",
        flush=True,
    )

    manifests: list[dict] = []
    failed = False

    def one(capture: Capture) -> dict:
        return run_log(capture, max_issuers=args.max_issuers, delay=args.delay)

    workers = min(args.jobs, len(captures))
    if workers <= 1:
        for capture in captures:
            try:
                manifests.append(one(capture))
            except Exception as exc:
                failed = True
                print(f"[{capture.label}] FAILED: {exc}", flush=True)
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="issuers") as pool:
            futures = {pool.submit(one, capture): capture for capture in captures}
            for future in as_completed(futures):
                capture = futures[future]
                try:
                    manifests.append(future.result())
                except Exception as exc:
                    failed = True
                    print(f"[{capture.label}] FAILED: {exc}", flush=True)

    fetched = sum(int(row.get("fetched") or 0) for row in manifests)
    print(f"run complete; fetched {fetched} new issuers", flush=True)
    if failed or any(row.get("stopped") for row in manifests):
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
