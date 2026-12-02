"""Budgeted preservation of Static CT API (tiled) logs into CERTLEDGER_DATA/entries.

Companion to `preserve_beginnings.py` for the `tiled_logs` array. Fetches
`<monitoring>/checkpoint`, verifies it against the Chrome-list key and submission
prefix when asked, then downloads `tile/data/<N>` (and trailing `.p/<W>` partials)
into append-only shard files. Resume is by tile index in `cursor.json`.

Default targets follow HARVEST-PLAN.md: IPng Gouda2026h1, Halloumi2026h1, and
Google CoachAndHorses2026h2 (state-less / rejected, large, invisible to a logs-only walk).

  python tools/preserve_tiles.py --jobs 3
  python tools/preserve_tiles.py --log Gouda2026h1 --max-tiles 1000
"""

from __future__ import annotations

import argparse
import base64
import datetime
import json
import sys
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT.parent / "ctspy"))
sys.path.insert(0, str(ROOT))

from ctspy import checkpoint as ct_checkpoint  # noqa: E402
from ctspy import tiles as ct_tiles  # noqa: E402
from ctspy.errors import CtspyError  # noqa: E402

from certledger.datapath import data_root  # noqa: E402

USER_AGENT = "certledger-preserve-tiles/0 (monitor capture; read-only GET)"
ALL_LOGS_LIST = "https://www.gstatic.com/ct/log_list/v3/all_logs_list.json"
DEFAULT_LOGS = (
    "Gouda2026h1",
    "Halloumi2026h1",
    "CoachAndHorses2026h2",
)


def utc_now() -> str:
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def get_bytes(url: str, *, retries: int = 5, accept: str | None = None) -> bytes:
    last: Exception | None = None
    headers = {"User-Agent": USER_AGENT, "Accept-Encoding": "identity"}
    if accept:
        headers["Accept"] = accept
    for attempt in range(retries):
        try:
            request = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(request, timeout=120) as response:
                return response.read()
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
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


def slugify(description: str) -> str:
    out: list[str] = []
    for ch in description.lower():
        if ch.isalnum():
            out.append(ch)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-") or "log"


def _aliases(operator: str, description: str) -> set[str]:
    bare = description.replace("'", "").replace('"', "")
    if bare.lower().endswith(" log"):
        bare = bare[: -len(" log")]
    bare = " ".join(bare.split())
    tip = bare.split()[-1] if bare.split() else bare
    return {
        description.casefold(),
        bare.casefold(),
        tip.casefold(),
        f"{operator} {tip}".casefold(),
        f"{operator} {bare}".casefold(),
    }


def find_tiled_logs(names: tuple[str, ...] | list[str]) -> list[dict]:
    document = json.loads(get_bytes(ALL_LOGS_LIST))
    wanted = {name.casefold() for name in names}
    found: list[dict] = []
    seen: set[str] = set()
    for operator in document.get("operators", []):
        op_name = operator.get("name", "")
        for log in operator.get("tiled_logs") or []:
            description = log.get("description") or ""
            aliases = _aliases(op_name, description)
            hit = next((name for name in names if name.casefold() in aliases), None)
            if hit is None:
                continue
            monitoring = (log.get("monitoring_url") or "").rstrip("/")
            submission = (log.get("submission_url") or "").rstrip("/")
            if not monitoring or monitoring in seen:
                continue
            seen.add(monitoring)
            state = log.get("state") or {}
            state_name = next(iter(state), "none") if isinstance(state, dict) else "none"
            short = " ".join(
                description.replace("'", "").replace('"', "").removesuffix(" Log").split()
            )
            found.append(
                {
                    "description": description,
                    "short": short,
                    "monitoring_url": monitoring,
                    "submission_url": submission,
                    "key": log.get("key"),
                    "log_id": log.get("log_id") or log.get("id"),
                    "state": state_name,
                    "operator": op_name,
                    "matched": hit,
                }
            )
            wanted.discard(hit.casefold())
    if wanted:
        raise SystemExit(f"tiled logs not found on all_logs_list.json: {sorted(wanted)}")
    order = {name.casefold(): i for i, name in enumerate(names)}
    found.sort(key=lambda row: order.get(str(row["matched"]).casefold(), 10_000))
    return found


class TileCapture:
    def __init__(self, log: dict, root: Path) -> None:
        self.log = log
        self.dir = root / "entries" / slugify(log["short"] or log["description"])
        self.dir.mkdir(parents=True, exist_ok=True)
        (self.dir / "tiles").mkdir(exist_ok=True)
        self.cursor_path = self.dir / "cursor.json"
        self.cursor = self._load()

    def _load(self) -> dict:
        if self.cursor_path.is_file():
            return json.loads(self.cursor_path.read_text(encoding="utf-8"))
        return {
            "schema": "certledger.preserve-tiles-cursor/1",
            "kind": "static-ct-api",
            "description": self.log["description"],
            "monitoring_url": self.log["monitoring_url"],
            "submission_url": self.log.get("submission_url"),
            "log_id": self.log.get("log_id"),
            "state": self.log.get("state"),
            "next_tile": 0,
            "tiles_written": 0,
            "bytes_written": 0,
            "entries_estimate": 0,
            "started_utc": utc_now(),
            "updated_utc": utc_now(),
            "checkpoint": None,
            "checkpoint_verified": False,
            "transport_verified": False,
            "note": (
                "tiles are stored as served; authenticity of the head is the checkpoint "
                "signature when verified. Individual data tiles are not re-proved into the root here."
            ),
        }

    def save(self) -> None:
        self.cursor["updated_utc"] = utc_now()
        tmp = self.cursor_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self.cursor, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(self.cursor_path)


def fetch_checkpoint(log: dict, *, verify: bool) -> dict:
    body = get_bytes(f"{log['monitoring_url']}/checkpoint")
    verified = False
    tree_size = None
    origin = None
    root_hash = None
    if verify and log.get("key") and log.get("submission_url"):
        try:
            parsed, _sig = ct_checkpoint.verify_static_log_checkpoint(
                body,
                log["submission_url"],
                base64.b64decode(log["key"]),
            )
            verified = True
            tree_size = parsed.size
            origin = parsed.origin
            root_hash = base64.b64encode(parsed.root_hash).decode()
        except (CtspyError, ValueError) as exc:
            raise RuntimeError(f"{log['monitoring_url']}: checkpoint verify failed: {exc}") from exc
    else:
        parsed = ct_checkpoint.parse_checkpoint(body)
        tree_size = parsed.size
        origin = parsed.origin
        root_hash = base64.b64encode(parsed.root_hash).decode()
    return {
        "tree_size": tree_size,
        "origin": origin,
        "sha256_root_hash": root_hash,
        "checkpoint_verified": verified,
        "octets": len(body),
        "fetched_utc": utc_now(),
        "raw_path": "checkpoint",
    }


def tile_url(monitoring: str, index: int, width: int | None = None) -> str:
    path = ct_tiles.tile_path(
        0,
        index,
        width if width is not None else ct_tiles.FULL_WIDTH,
        kind="data",
    )
    return f"{monitoring}/{path}"


def run_log(
    capture: TileCapture,
    *,
    max_tiles: int,
    max_bytes: int,
    verify_checkpoint: bool,
    delay: float,
) -> int:
    tag = capture.log.get("short") or capture.log["description"]

    def say(msg: str) -> None:
        print(f"[{tag}] {msg}", flush=True)

    checkpoint_body = get_bytes(f"{capture.log['monitoring_url']}/checkpoint")
    (capture.dir / "checkpoint").write_bytes(checkpoint_body)
    head = fetch_checkpoint(capture.log, verify=verify_checkpoint)
    capture.cursor["checkpoint"] = head
    capture.cursor["checkpoint_verified"] = head["checkpoint_verified"]
    tree_size = int(head["tree_size"] or 0)
    full_tiles = tree_size // ct_tiles.FULL_WIDTH
    partial = tree_size % ct_tiles.FULL_WIDTH
    start = int(capture.cursor["next_tile"])
    written = 0
    bytes_this = 0
    say(
        f"resume@tile {start} tree_size={tree_size} full_tiles={full_tiles} "
        f"partial={partial} state={capture.log.get('state')} "
        f"verified={head['checkpoint_verified']}"
    )
    tile = start
    while tile < full_tiles + (1 if partial else 0):
        if written >= max_tiles:
            break
        if capture.cursor["bytes_written"] >= max_bytes and written > 0:
            break
        if capture.cursor["bytes_written"] >= max_bytes and tile == start:
            say(f"already at byte budget ({max_bytes})")
            break
        width = None
        if tile == full_tiles and partial:
            width = partial
        url = tile_url(capture.log["monitoring_url"], tile, width)
        try:
            body = get_bytes(url, accept="application/octet-stream")
        except urllib.error.HTTPError as exc:
            say(f"HTTP {exc.code} for {url}; stopping")
            capture.save()
            return written
        name = f"tile-data-{tile:08d}" + (f".p{width}" if width else "") + ".bin"
        path = capture.dir / "tiles" / name
        path.write_bytes(body)
        try:
            entries = len(ct_tiles.parse_data_tile(body))
        except CtspyError:
            entries = 0
        capture.cursor["next_tile"] = tile + 1
        capture.cursor["tiles_written"] += 1
        capture.cursor["bytes_written"] += len(body)
        capture.cursor["entries_estimate"] += entries
        written += 1
        bytes_this += len(body)
        tile += 1
        if written == 1 or written % 20 == 0:
            capture.save()
            say(
                f"{capture.cursor['tiles_written']} tiles "
                f"(~{capture.cursor['entries_estimate']} entries, "
                f"{capture.cursor['bytes_written'] / (1024**3):.3f} GiB) next_tile={tile}"
            )
        if delay:
            time.sleep(delay)
    capture.save()
    say(
        f"done this run: +{written} tiles (+{bytes_this / (1024**2):.1f} MiB); "
        f"total tiles={capture.cursor['tiles_written']} next={capture.cursor['next_tile']}"
    )
    return written


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--log", action="append", dest="logs")
    parser.add_argument("--max-tiles", type=int, default=20_000)
    parser.add_argument("--max-bytes", type=parse_size, default=parse_size("64GiB"))
    parser.add_argument("--delay", type=float, default=0.02)
    parser.add_argument("--jobs", type=int, default=1)
    parser.add_argument(
        "--verify-checkpoint",
        action=argparse.BooleanOptionalAction,
        default=True,
    )
    args = parser.parse_args(argv)
    if args.jobs < 1:
        raise SystemExit("--jobs must be >= 1")

    root = data_root(ensure=True)
    names = tuple(args.logs) if args.logs else DEFAULT_LOGS
    logs = find_tiled_logs(names)
    print(f"CERTLEDGER_DATA={root} jobs={min(args.jobs, max(len(logs), 1))} (tiles)", flush=True)

    def one(log: dict) -> int:
        return run_log(
            TileCapture(log, root),
            max_tiles=args.max_tiles,
            max_bytes=args.max_bytes,
            verify_checkpoint=args.verify_checkpoint,
            delay=args.delay,
        )

    total = 0
    workers = min(args.jobs, len(logs))
    if workers <= 1:
        for log in logs:
            total += one(log)
    else:
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="tiles") as pool:
            futures = {pool.submit(one, log): log for log in logs}
            for future in as_completed(futures):
                log = futures[future]
                try:
                    total += future.result()
                except Exception as exc:
                    print(f"[{log.get('short')}] FAILED: {exc}", flush=True)
                    raise
    print(f"run complete; wrote {total} new tiles", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
