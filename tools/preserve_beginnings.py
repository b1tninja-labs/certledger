"""Budgeted preservation of the start of named CT logs into CERTLEDGER_DATA/entries.

HARVEST-PLAN.md sequencing step 2: a bounded slice from index 0 outward, DigiCert Sphinx2026h1 and
Wyvern2026h1 first (rejected, ~1.2B leaves measured to exist nowhere else). This is a capture tool
outside the package, same honesty as `tools/corpus.py`: HTTP is not a trust decision
(`transport.verified` is false in spirit), authenticity comes from verifying the STH against the
key published beside the log on the Chrome list when `--verify-sth` is passed.

Resume is by cursor file. Shards are append-only length-prefixed records so a crash does not force
a rewrite. Rate-limit (429) backs off and records; it never becomes an absence claim.

  python tools/preserve_beginnings.py
  python tools/preserve_beginnings.py --max-entries 1000000 --max-bytes 8GiB
"""

from __future__ import annotations

import argparse
import base64
import datetime
import http.client
import json
import struct
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT))

from certledger.datapath import data_root  # noqa: E402
from ctspy import sth as ctsth  # noqa: E402
from ctspy.ecdsa import EcdsaKey, verify_sha256  # noqa: E402

USER_AGENT = "certledger-preserve/0 (monitor capture; read-only GET)"
ALL_LOGS_LIST = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
DEFAULT_PAGE = 256
RECORD_MAGIC = b"CLE1"  # certledger entry record v1
SHARD_ENTRIES = 50_000

# HARVEST-PLAN.md step 2 priority pair.
DEFAULT_LOGS = (
    "DigiCert Sphinx2026h1",
    "DigiCert Wyvern2026h1",
)


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def get_bytes(url: str, *, retries: int = 5) -> bytes:
    last: Exception | None = None
    for attempt in range(retries):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                time.sleep(min(60.0, 2.0**attempt))
                last = exc
                continue
            if exc.code in {500, 502, 503, 504}:
                time.sleep(1.5 * (attempt + 1))
                last = exc
                continue
            raise
        except (
            urllib.error.URLError,
            TimeoutError,
            OSError,
            http.client.IncompleteRead,
            http.client.RemoteDisconnected,
        ) as exc:
            # Truncated bodies show up as IncompleteRead, not URLError; retry like transport noise.
            last = exc
            time.sleep(1.5 * (attempt + 1))
    raise RuntimeError(f"{url}: no answer after {retries} attempts ({last})")


def get_json(url: str) -> dict:
    return json.loads(get_bytes(url))


def parse_size(text: str) -> int:
    raw = text.strip().upper().replace(" ", "")
    units = {
        "": 1,
        "B": 1,
        "K": 1024,
        "KB": 1024,
        "KIB": 1024,
        "M": 1024**2,
        "MB": 1024**2,
        "MIB": 1024**2,
        "G": 1024**3,
        "GB": 1024**3,
        "GIB": 1024**3,
        "T": 1024**4,
        "TB": 1024**4,
        "TIB": 1024**4,
    }
    for suffix, mul in sorted(units.items(), key=lambda item: -len(item[0])):
        if raw.endswith(suffix) and suffix:
            return int(float(raw[: -len(suffix)]) * mul)
    return int(raw)


def slugify(description: str) -> str:
    out = []
    for ch in description.lower():
        if ch.isalnum():
            out.append(ch)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-") or "log"


def _log_aliases(operator: str, description: str) -> set[str]:
    """Match Chrome's `DigiCert 'Sphinx2026h1' Log` against short names callers type."""
    bare = description.replace("'", "").replace('"', "")
    if bare.lower().endswith(" log"):
        bare = bare[: -len(" log")]
    bare = " ".join(bare.split())
    tokens = bare.split()
    # last token is usually Sphinx2026h1
    tip = tokens[-1] if tokens else bare
    return {
        description.casefold(),
        bare.casefold(),
        tip.casefold(),
        f"{operator} {tip}".casefold(),
        f"{operator} {bare}".casefold(),
    }


def find_logs(names: tuple[str, ...] | list[str]) -> list[dict]:
    document = get_json(ALL_LOGS_LIST)
    wanted = {name.casefold() for name in names}
    found: list[dict] = []
    seen_origins: set[str] = set()
    for operator in document.get("operators", []):
        op_name = operator.get("name", "")
        for log in list(operator.get("logs") or []) + list(operator.get("tiled_logs") or []):
            description = log.get("description") or ""
            aliases = _log_aliases(op_name, description)
            hit = next((name for name in names if name.casefold() in aliases), None)
            if hit is None:
                continue
            origin = (log.get("url") or "").rstrip("/")
            if not origin or origin in seen_origins:
                continue
            seen_origins.add(origin)
            state = log.get("state") or {}
            state_name = next(iter(state), "none") if isinstance(state, dict) else "none"
            short = " ".join(
                description.replace("'", "").replace('"', "").removesuffix(" Log").split()
            )
            found.append(
                {
                    "description": description,
                    "short": short,
                    "origin": origin,
                    "key": log.get("key"),
                    "log_id": log.get("log_id"),
                    "state": state_name,
                    "operator": op_name,
                    "matched": hit,
                }
            )
            wanted.discard(hit.casefold())
    if wanted:
        raise SystemExit(f"logs not found on all_logs_list.json: {sorted(wanted)}")
    # Keep caller order.
    order = {name.casefold(): i for i, name in enumerate(names)}
    found.sort(key=lambda row: order.get(str(row["matched"]).casefold(), 10_000))
    return found


def encode_record(index: int, leaf: bytes, extra: bytes) -> bytes:
    return (
        RECORD_MAGIC
        + struct.pack(">QII", index, len(leaf), len(extra))
        + leaf
        + extra
    )


class LogCapture:
    def __init__(self, log: dict, root: Path) -> None:
        self.log = log
        self.dir = root / "entries" / slugify(log["short"] or log["description"])
        self.dir.mkdir(parents=True, exist_ok=True)
        self.cursor_path = self.dir / "cursor.json"
        self.cursor = self._load_cursor()

    def _load_cursor(self) -> dict:
        if self.cursor_path.is_file():
            return json.loads(self.cursor_path.read_text(encoding="utf-8"))
        return {
            "schema": "certledger.preserve-cursor/1",
            "origin": self.log["origin"],
            "description": self.log["description"],
            "log_id": self.log.get("log_id"),
            "state": self.log.get("state"),
            "next_index": 0,
            "entries_written": 0,
            "bytes_written": 0,
            "shard_index": 0,
            "shard_count": 0,
            "started_utc": utc_now(),
            "updated_utc": utc_now(),
            "head": None,
            "transport_verified": False,
            "note": "authenticity is the log signature over the STH when verified; HTTP is not trust",
        }

    def save(self) -> None:
        self.cursor["updated_utc"] = utc_now()
        tmp = self.cursor_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.cursor, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.cursor_path)

    def shard_path(self) -> Path:
        return self.dir / f"shard-{self.cursor['shard_index']:06d}.cle1"

    def append(self, index: int, leaf: bytes, extra: bytes) -> int:
        if self.cursor["shard_count"] >= SHARD_ENTRIES:
            self.cursor["shard_index"] += 1
            self.cursor["shard_count"] = 0
        record = encode_record(index, leaf, extra)
        path = self.shard_path()
        with path.open("ab") as handle:
            handle.write(record)
        self.cursor["next_index"] = index + 1
        self.cursor["entries_written"] += 1
        self.cursor["bytes_written"] += len(record)
        self.cursor["shard_count"] += 1
        return len(record)


def fetch_head(origin: str, key_b64: str | None, *, verify: bool) -> dict:
    payload = get_json(f"{origin}/ct/v1/get-sth")
    head = ctsth.SignedTreeHeadV1.from_v1_json(payload)
    verified = False
    if verify and key_b64:
        key = EcdsaKey.from_spki(base64.b64decode(key_b64))
        verified = verify_sha256(key, head.transcript(), head.signature)
        if not verified:
            raise RuntimeError(f"{origin}: STH signature did not verify under the list key")
    return {
        "tree_size": head.tree_size,
        "timestamp": head.timestamp,
        "sha256_root_hash": base64.b64encode(head.root_hash).decode(),
        "tree_head_signature": base64.b64encode(head.signature).decode(),
        "signature_verified": verified,
        "fetched_utc": utc_now(),
    }


def run_log(
    capture: LogCapture,
    *,
    max_entries: int,
    max_bytes: int,
    page: int,
    verify_sth: bool,
    delay: float,
) -> int:
    tag = capture.log.get("short") or capture.log["description"]

    def say(msg: str) -> None:
        print(f"[{tag}] {msg}", flush=True)

    head = fetch_head(capture.log["origin"], capture.log.get("key"), verify=verify_sth)
    capture.cursor["head"] = head
    tree_size = int(head["tree_size"])
    start = int(capture.cursor["next_index"])
    budget_entries = max_entries
    written_this_run = 0
    bytes_this_run = 0
    say(
        f"resume@{start} tree_size={tree_size} "
        f"state={capture.log.get('state')} verified={head['signature_verified']}"
    )
    index = start
    observed_page = page
    while index < tree_size:
        if written_this_run >= budget_entries or (
            capture.cursor["bytes_written"] >= max_bytes and written_this_run > 0
        ):
            break
        if capture.cursor["bytes_written"] >= max_bytes and start == index:
            say(f"already at byte budget ({max_bytes}); nothing more this run")
            break
        end = min(index + observed_page - 1, tree_size - 1)
        url = f"{capture.log['origin']}/ct/v1/get-entries?start={index}&end={end}"
        try:
            payload = get_json(url)
        except urllib.error.HTTPError as exc:
            say(f"HTTP {exc.code} at index {index}; stopping this log")
            capture.save()
            return written_this_run
        entries = payload.get("entries") or []
        if not entries:
            say(f"empty page at {index} inside tree_size={tree_size}; stopping")
            break
        observed_page = min(observed_page, len(entries))
        for offset, item in enumerate(entries):
            leaf = base64.b64decode(item["leaf_input"])
            extra = base64.b64decode(item["extra_data"])
            nbytes = capture.append(index + offset, leaf, extra)
            written_this_run += 1
            bytes_this_run += nbytes
            if written_this_run >= budget_entries:
                break
            if capture.cursor["bytes_written"] >= max_bytes:
                break
        index = int(capture.cursor["next_index"])
        if written_this_run == len(entries) or written_this_run % 5_000 < len(entries):
            capture.save()
            say(
                f"{capture.cursor['entries_written']} entries "
                f"({capture.cursor['bytes_written'] / (1024**3):.3f} GiB) next={index}"
            )
        if delay:
            time.sleep(delay)
    capture.save()
    say(
        f"done this run: +{written_this_run} entries (+{bytes_this_run / (1024**2):.1f} MiB); "
        f"total {capture.cursor['entries_written']} / next={capture.cursor['next_index']}"
    )
    return written_this_run


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--log",
        action="append",
        dest="logs",
        help="log description to capture (repeatable); default: Sphinx2026h1 then Wyvern2026h1",
    )
    parser.add_argument(
        "--max-entries",
        type=int,
        default=2_000_000,
        help="max new entries to fetch per log this run (default 2000000)",
    )
    parser.add_argument(
        "--max-bytes",
        type=parse_size,
        default=parse_size("32GiB"),
        help="stop a log once its on-disk shards reach this size (default 32GiB)",
    )
    parser.add_argument("--page", type=int, default=DEFAULT_PAGE)
    parser.add_argument("--delay", type=float, default=0.05, help="pause between pages")
    parser.add_argument(
        "--jobs",
        type=int,
        default=1,
        help="how many logs to walk concurrently (default 1; each log still writes its own shards)",
    )
    parser.add_argument(
        "--verify-sth",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="verify get-sth against the Chrome list key (default on)",
    )
    args = parser.parse_args(argv)
    if args.jobs < 1:
        raise SystemExit("--jobs must be >= 1")

    root = data_root(ensure=True)
    names = tuple(args.logs) if args.logs else DEFAULT_LOGS
    resolved = find_logs(names)
    logs = [log for log in resolved if log["origin"]]
    for log in resolved:
        if not log["origin"]:
            print(f"skip {log['description']}: no RFC 6962 url", flush=True)
    print(f"CERTLEDGER_DATA={root} jobs={min(args.jobs, max(len(logs), 1))}", flush=True)

    def one(log: dict) -> int:
        return run_log(
            LogCapture(log, root),
            max_entries=args.max_entries,
            max_bytes=args.max_bytes,
            page=args.page,
            verify_sth=args.verify_sth,
            delay=args.delay,
        )

    total = 0
    workers = min(args.jobs, len(logs))
    if workers <= 1:
        for log in logs:
            total += one(log)
    else:
        failures = 0
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="preserve") as pool:
            futures = {pool.submit(one, log): log for log in logs}
            for future in as_completed(futures):
                log = futures[future]
                try:
                    total += future.result()
                except Exception as exc:
                    failures += 1
                    print(f"[{log.get('short')}] FAILED: {exc}", flush=True)
        if failures:
            print(f"run complete with {failures} failed log(s); wrote {total} new entries", flush=True)
            return 1
    print(f"run complete; wrote {total} new entries", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
