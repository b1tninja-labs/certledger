"""The harvest-fleet heads command is one fixed --only list.

No network. What is pinned is the set a schedule would otherwise retype, and
that `main` hands that list to `heads_journal.main` rather than fetching itself.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path
from typing import Any

import pytest

TOOL = Path(__file__).resolve().parents[1] / "tools" / "heads_harvest_set.py"

FLEET = (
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


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("heads_harvest_set", TOOL)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {TOOL}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


harvest = _load()


def test_the_fleet_tuple_is_the_active_harvest_set() -> None:
    assert harvest.HARVEST_LOGS == FLEET


def test_main_forwards_that_list_and_any_extra_flags(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_main(argv: list[str] | None = None) -> int:
        seen["argv"] = argv
        return 7

    monkeypatch.setattr(harvest.heads_journal, "main", fake_main)
    assert harvest.main(["--dir", "heads"]) == 7
    assert seen["argv"] == [flag for name in FLEET for flag in ("--only", name)] + [
        "--dir",
        "heads",
    ]
