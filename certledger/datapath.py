"""Where harvest and measurement artifacts live on this machine.

These paths are **not** trust inputs. Trust model I1 forbids ambient certificate stores and proxy
environment variables; a configured data directory is ordinary configuration about where to write
bytes that a pin or a signature must still prove. Callers (tools, stdio drivers, sibling importers)
resolve it the same way so a relocated host does not fork the layout by accident.

Resolution order for each root:

1. The matching environment variable, if set and non-empty.
2. The same key in the repository-root `.env` file (path only; no shell expansion).
3. Otherwise raise: a silent default under the repo would put multi-terabyte harvest output in git's
   working tree, which is how scratch files get committed.
"""

from __future__ import annotations

import os
from pathlib import Path

from .errors import CertLedgerError

__all__ = [
    "CERTLEDGER_DATA_KEY",
    "TRUSTATLAS_DATA_KEY",
    "data_root",
    "load_repo_env",
    "repo_root",
    "trustatlas_root",
]

CERTLEDGER_DATA_KEY = "CERTLEDGER_DATA"
TRUSTATLAS_DATA_KEY = "TRUSTATLAS_DATA"

_REPO_ROOT = Path(__file__).resolve().parent.parent


class DataPathUnset(CertLedgerError):
    """Neither the environment nor the repo `.env` names a data directory."""


def repo_root() -> Path:
    """The certledger git repository root (where `.env` lives)."""
    return _REPO_ROOT


def load_repo_env(*, path: Path | None = None) -> dict[str, str]:
    """Parse `KEY=VALUE` lines from the repo `.env`. Comments and blank lines are skipped.

    Only paths and similar configuration belong here. Values are taken literally; quote stripping
    is limited to a matching pair of single or double quotes around the whole value.
    """
    env_path = path if path is not None else _REPO_ROOT / ".env"
    if not env_path.is_file():
        return {}
    out: dict[str, str] = {}
    for raw in env_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        if not key or key.startswith("#"):
            continue
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in {'"', "'"}:
            value = value[1:-1]
        out[key] = value
    return out


def _resolve(key: str) -> Path:
    raw = os.environ.get(key, "").strip()
    if not raw:
        raw = load_repo_env().get(key, "").strip()
    if not raw:
        raise DataPathUnset(
            f"{key} is unset. Set it in the environment or in {_REPO_ROOT / '.env'} "
            f"(see that file after the M: relocation)."
        )
    return Path(raw)


def data_root(*, ensure: bool = False) -> Path:
    """`CERTLEDGER_DATA`: journal, heads, entries, leaf-shards, coverage, artifacts."""
    root = _resolve(CERTLEDGER_DATA_KEY)
    if ensure:
        for name in (
            "journal",
            "heads",
            "entries",
            "leaf-shards",
            "coverage",
            "artifacts",
        ):
            (root / name).mkdir(parents=True, exist_ok=True)
    return root


def trustatlas_root(*, ensure: bool = False) -> Path:
    """`TRUSTATLAS_DATA`: trustatlas collector artifacts (was `M:\\trustatlas`)."""
    root = _resolve(TRUSTATLAS_DATA_KEY)
    if ensure:
        for name in ("store", "sources", "raw", "joins"):
            (root / name).mkdir(parents=True, exist_ok=True)
    return root
