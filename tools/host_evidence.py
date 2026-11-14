"""Read a `pkgtrust.hosts/1` file and write `certledger.host-evidence/2` for an (empty) entry store.

    python tools/host_evidence.py HOSTS.json --out OUT.json

There is no fetch layer yet, so the store is empty and the output is the honest "not walked" answer for every
host. `--out` must be outside this repository's working tree.
"""

from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
import tempfile

_ROOT = pathlib.Path(__file__).resolve().parents[1]
# The same sibling checkouts pyproject's pytest `pythonpath` uses, until asn1core and ctspy are released.
for _path in (_ROOT, _ROOT.parent / "asn1core", _ROOT.parent / "ctspy"):
    sys.path.insert(0, str(_path))

from certledger import EntryStore  # noqa: E402
from certledger.hostevidence import document, render, sha256_of  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("hosts", type=pathlib.Path)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    arguments = parser.parse_args(argv)

    repository = pathlib.Path(__file__).resolve().parents[1]
    target = arguments.out.resolve()
    if repository in target.parents:
        print(
            "refused: --out is inside the repository; write scratch output elsewhere",
            file=sys.stderr,
        )
        return 2
    raw = arguments.hosts.read_bytes()
    try:
        result = document(json.loads(raw), EntryStore(), {}, source_sha256=sha256_of(raw))
    except ValueError as failure:
        print(f"refused: {failure}", file=sys.stderr)
        return 2
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(render(result))
    os.replace(temporary, target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
