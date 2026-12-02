"""Read Static CT data tiles the way ``tools/preserve_tiles.py`` writes them.

``entries/<slug>/tiles/tile-data-NNNNNNNN.bin`` is one full data tile (256 entries).
``tile-data-NNNNNNNN.pW.bin`` is the partial tile of width ``W`` at that same index.
``cursor.json`` beside the ``tiles`` directory is schema
``certledger.preserve-tiles-cursor/1``.

This module only reads. It does not resolve ``CERTLEDGER_DATA``; callers pass the slug
directory (tools use ``certledger.datapath.data_root``). Tile bytes are handed to
:func:`ctspy.tiles.parse_data_tile` and returned as that parser left them. A file that
does not parse raises from ctspy; it is not dropped and it is not repaired. The preserve
cursor's ``checkpoint_verified`` and ``transport_verified`` flags are returned as stored.
A file on disk is not a log signature, and this reader does not upgrade either flag.
"""

from __future__ import annotations

import json
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from ctspy.tiles import TileLeaf, parse_data_tile

from .errors import CertLedgerError

__all__ = [
    "TILE_CURSOR_SCHEMA",
    "TileFormatError",
    "iter_tile_files",
    "iter_tile_leaves",
    "load_tile_cursor",
]

TILE_CURSOR_SCHEMA = "certledger.preserve-tiles-cursor/1"

# Writer: f"tile-data-{tile:08d}" + (f".p{width}" if width else "") + ".bin"
# Width has no leading zero. A full tile has no ``.p`` suffix.
_TILE_NAME = re.compile(r"tile-data-(?P<index>\d{8})(?:\.p(?P<width>[1-9]\d*))?\.bin\Z")


class TileFormatError(CertLedgerError):
    """A preserve-tiles cursor is not the document this reader accepts."""


def iter_tile_files(slug_dir: Path) -> Iterator[Path]:
    """Yield data-tile paths under ``slug_dir / "tiles"``, in tile-index order.

    Full ``tile-data-NNNNNNNN.bin`` comes before ``tile-data-NNNNNNNN.pW.bin`` of the
    same index, and partials of one index follow their numeric width. Other names,
    including a ``.bin.tmp`` still being written and anything in a subdirectory, are
    left untouched.
    """
    directory = slug_dir / "tiles"
    if not directory.is_dir():
        raise FileNotFoundError(f"no tile directory at {directory}")
    matched = [path for path in directory.iterdir() if path.is_file() and _name_key(path.name)]
    matched.sort(key=lambda path: _require_key(path.name))
    yield from matched


def iter_tile_leaves(slug_dir: Path) -> Iterator[tuple[int, int, TileLeaf]]:
    """Yield ``(tile_index, leaf_index_in_tile, leaf)`` for every stored data tile.

    ``tile_index`` is the integer in the file name. ``leaf_index_in_tile`` is the
    position inside that tile, starting at 0, in the order :func:`parse_data_tile`
    returns. The log's own ``leaf_index`` extension stays on :attr:`TileLeaf.leaf_index`.
    The ``.pW`` suffix is the width the writer recorded; the leaves are whatever the
    parser reads out of the file.
    """
    for path in iter_tile_files(slug_dir):
        tile_index = _require_key(path.name)[0]
        for position, leaf in enumerate(parse_data_tile(path.read_bytes())):
            yield tile_index, position, leaf


def load_tile_cursor(slug_dir: Path) -> dict[str, Any]:
    """The preserve-tiles cursor for ``slug_dir``.

    Retries a torn read: the writer replaces ``cursor.json`` via a temporary file, and a
    reader can observe one failed open. A missing file is reported immediately. The schema
    must be :data:`TILE_CURSOR_SCHEMA`. A ``get-entries`` preserve cursor is a different
    store and is refused here.
    """
    path = slug_dir / "cursor.json"
    payload = _load_json(path)
    if not isinstance(payload, dict):
        raise TileFormatError(f"{path}: cursor is {type(payload).__name__}, not an object")
    schema = payload.get("schema")
    if schema != TILE_CURSOR_SCHEMA:
        raise TileFormatError(f"{path}: schema is {schema!r}, not {TILE_CURSOR_SCHEMA!r}")
    return payload


def _name_key(name: str) -> tuple[int, int, str] | None:
    """``(tile index, width, name)`` or ``None`` when ``name`` is not a preserved data tile.

    A full tile sorts as width 0 so it precedes every partial of the same index.
    """
    match = _TILE_NAME.fullmatch(name)
    if match is None:
        return None
    width_text = match.group("width")
    width = 0 if width_text is None else int(width_text)
    return (int(match.group("index")), width, name)


def _require_key(name: str) -> tuple[int, int, str]:
    key = _name_key(name)
    if key is None:
        raise TileFormatError(f"{name}: not a preserved data tile name")
    return key


def _load_json(path: Path) -> Any:
    last: OSError | json.JSONDecodeError | UnicodeError | None = None
    for attempt in range(1, 4):
        try:
            return json.loads(path.read_text(encoding="utf-8"))
        except FileNotFoundError:
            raise
        except (OSError, json.JSONDecodeError, UnicodeError) as exc:
            last = exc
            if attempt < 3:
                time.sleep(0.05)
    if last is None:
        raise TileFormatError(f"{path}: unreadable")
    raise TileFormatError(f"{path}: {type(last).__name__}: {last}") from last
