"""Coverage from preserve cursors (`cl.query-cover`).

A preserve cursor is a budget, not a proof that stored leaves hash to a signed root.
This module reports how far each cursor says it has read. `complete` is false on every
log, including when that budget equals the tree size written on the cursor.
`may_claim_absent` is false on the document, because one directory is one path
(trust model I5).

An entries cursor (`CURSOR_SCHEMA`) yields kind `entries`. `stored_through` is
`next_index` and `tree_size` is `head["tree_size"]`. A tile cursor
(`TILE_CURSOR_SCHEMA`) yields kind `tiles`. `stored_through` is `next_tile` and
`tree_size` is `checkpoint["tree_size"]`. Any other schema, a missing file, invalid
JSON, or a non-object yields kind `unknown` with nothing stored. One bad cursor does
not drop the others.

A negative counter, a boolean, or any non-int is not progress: `stored_through` becomes
0 and `tree_size` becomes None. The index fields are the counters. A verified flag on
the cursor is the writer's note, and this module leaves signatures unchecked.

`state` is `not-walked` when every log's `stored_through` is 0, which includes an empty
input. Otherwise `state` is `partial`.

The only files read are `cursor.json` inside the directories the caller passed.
"""

from __future__ import annotations

import json
import time
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

from .harvestio import CURSOR_SCHEMA
from .queryschema import COVER_SCHEMA
from .tileio import TILE_CURSOR_SCHEMA

__all__ = ["coverage_from_cursors"]

# preserve_beginnings and preserve_tiles replace cursor.json by renaming a temporary file.
# A reader can lose that race once, so two extra reads follow the first.
_READ_ATTEMPTS = 3
_RETRY_PAUSE_SECONDS = 0.05

Kind = Literal["entries", "tiles", "unknown"]


def coverage_from_cursors(slug_dirs: Sequence[Path]) -> dict[str, Any]:
    """Build the coverage document (`COVER_SCHEMA`) from preserve directories.

    Each directory contributes one log, named by the directory, and the logs are sorted
    by that name. `stored_through` is the cursor's resume index: `next_index` for an
    entries cursor and `next_tile` for a tile cursor.
    """
    logs = [_log_from_cursor(slug_dir) for slug_dir in slug_dirs]
    logs.sort(key=_slug_key)
    nothing_stored = all(row["stored_through"] == 0 for row in logs)
    state: Literal["partial", "not-walked"] = "not-walked" if nothing_stored else "partial"
    return {
        "schema": COVER_SCHEMA,
        "state": state,
        "may_claim_absent": False,
        "logs": logs,
    }


def _log_from_cursor(slug_dir: Path) -> dict[str, Any]:
    """One log row for `slug_dir`. A failure here is an unknown log, not an exception."""
    payload = _read_cursor(slug_dir / "cursor.json")
    slug = slug_dir.name
    if payload is None:
        return _row(slug, "unknown", 0, None)
    schema = payload.get("schema")
    if schema == CURSOR_SCHEMA:
        return _row(
            slug,
            "entries",
            _count(payload.get("next_index")),
            _tree_size(payload.get("head")),
        )
    if schema == TILE_CURSOR_SCHEMA:
        return _row(
            slug,
            "tiles",
            _count(payload.get("next_tile")),
            _tree_size(payload.get("checkpoint")),
        )
    return _row(slug, "unknown", 0, None)


def _row(
    log_slug: str,
    kind: Kind,
    stored_through: int,
    tree_size: int | None,
) -> dict[str, Any]:
    """One log row. `complete` stays false: a cursor is a budget, not a tree hash."""
    return {
        "log_slug": log_slug,
        "kind": kind,
        "stored_through": stored_through,
        "tree_size": tree_size,
        "complete": False,
    }


def _read_cursor(path: Path) -> dict[str, Any] | None:
    """The JSON object at `path`, or None when it is missing, unreadable, or not an object.

    A missing file returns immediately. Invalid JSON and a failed open are retried, because
    the writer publishes the file by rename and one read can land on the replace.
    """
    for attempt in range(_READ_ATTEMPTS):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            return None
        except (OSError, json.JSONDecodeError, UnicodeError):
            if attempt + 1 < _READ_ATTEMPTS:
                time.sleep(_RETRY_PAUSE_SECONDS)
            continue
        if isinstance(payload, dict):
            return payload
        return None
    return None


def _count(value: object) -> int:
    """A non-negative int counter, or 0 when the cursor does not hold one."""
    parsed = _nonnegative(value)
    return 0 if parsed is None else parsed


def _tree_size(container: object) -> int | None:
    """`tree_size` when `container` is an object that holds a non-negative int."""
    if not isinstance(container, dict) or "tree_size" not in container:
        return None
    return _nonnegative(container["tree_size"])


def _nonnegative(value: object) -> int | None:
    """The value when it is a non-negative int. A boolean is not a counter."""
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return None
    return value


def _slug_key(row: dict[str, Any]) -> str:
    slug = row["log_slug"]
    return slug if isinstance(slug, str) else ""
