"""Journal signed tree heads for the active harvest fleet.

The names below are the `--only` set a schedule would otherwise repeat. Fetch,
verify, and the on-disk journal stay in `heads_journal`; this file only builds
that argument list and calls `main`.

  python tools/heads_harvest_set.py
  python tools/heads_harvest_set.py --dir D:\\data\\certledger\\heads
"""

from __future__ import annotations

import sys
from pathlib import Path

# `python tools/heads_harvest_set.py` puts tools/ on sys.path[0]. An import from
# the test suite does not, and heads_journal is a script, not a package.
_TOOLS = Path(__file__).resolve().parent
if str(_TOOLS) not in sys.path:
    sys.path.insert(0, str(_TOOLS))

import heads_journal  # noqa: E402

# Tip names `heads_journal --only` matches. This is the fleet preserve jobs are
# downloading; a later schedule is `python tools/heads_harvest_set.py`.
HARVEST_LOGS: tuple[str, ...] = (
    "Sphinx2026h1",
    "Wyvern2026h1",
    "Elephant2026h1",
    "Mammoth2026h1",
    "Sabre2026h1",
    "Tiger2026h1",
    "Mammoth2026h2",
    "Sabre2026h2",
    "Gouda2026h1",
    "Halloumi2026h1",
    "CoachAndHorses2026h2",
)


def harvest_argv(extra: list[str] | None = None) -> list[str]:
    """`--only` for each fleet log, then any further heads_journal flags."""
    argv = [flag for name in HARVEST_LOGS for flag in ("--only", name)]
    if extra:
        argv.extend(extra)
    return argv


def main(argv: list[str] | None = None) -> int:
    extra = list(sys.argv[1:] if argv is None else argv)
    return heads_journal.main(harvest_argv(extra))


if __name__ == "__main__":
    raise SystemExit(main())
