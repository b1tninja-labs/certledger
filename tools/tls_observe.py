"""`cl.tls-observe-driver`: read a `pkgtrust.hosts/1` file, observe each host once, write `certledger.host-chain/1`.

    python tools/tls_observe.py --vantage local:PROVIDER:REGION:asNNN --hosts HOSTS.json --out OUT.json

This driver dials real hosts, so it refuses to start unless the caller names both the vantage (where the run
happens, in the `Vantage.label()` spelling `TRUSTCLASS:PROVIDER:REGION:asN`, or `unknown-as` for the last
part) and the host list. There is no default for either: a run is the owner's decision (ROADMAP row
`cl.tls-observe-live`), and a default would make it something that can happen by accident.

The host list is read by `certledger.hostevidence.document`, the reader `tools/host_evidence.py` uses, so the
two tools agree on what `pkgtrust.hosts/1` means. Hosts pkgtrust rejected are recorded as `skipped` and never
dialled. Every connection goes through the package's own `Resolver` and `Transport` (no trust store, no proxy
or certificate environment variables), `ObservationRun` holds the run to one handshake per host, and the
document is checked with `endpoint.validate` before anything is written. `--out` must be outside this
repository's working tree. Importing this file dials nothing.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import pathlib
import sys
import tempfile
from collections.abc import Callable, Sequence
from typing import Any

_ROOT = pathlib.Path(__file__).resolve().parents[1]
# The same sibling checkouts pyproject's pytest `pythonpath` uses, until the siblings are released.
for _path in (_ROOT, _ROOT.parent / "asn1core", _ROOT.parent / "ctspy", _ROOT.parent / "pkix"):
    if str(_path) not in sys.path:
        sys.path.insert(0, str(_path))

from certledger import DirectTransport, EntryStore, endpoint, hostevidence  # noqa: E402
from certledger.endpoint import EndpointObservation, ObservationError, ObservationRun  # noqa: E402
from certledger.path import TrustClass, Vantage  # noqa: E402
from certledger.transport import Resolver, SystemResolver, Transport  # noqa: E402

Clock = Callable[[], datetime.datetime]
PATH_ID = "tls-observe-driver"


class Refused(Exception):
    """The driver will not run with these arguments or this input. The message is for the operator."""


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def parse_vantage(label: str) -> Vantage:
    """The `Vantage` whose `label()` is `label`, so the receipt in every row is exactly what the owner typed."""
    parts = label.split(":")
    if len(parts) != 4 or not all(part.strip() == part and part for part in parts):
        raise Refused(
            f"--vantage {label!r} is not TRUSTCLASS:PROVIDER:REGION:asN (or unknown-as), "
            f"for example 'local:home:eu-west:as64496'"
        )
    trust, provider, region, asn = parts
    try:
        trust_class = TrustClass(trust)
    except ValueError:
        raise Refused(
            f"--vantage trust class {trust!r} is not one of {[item.value for item in TrustClass]}"
        ) from None
    if asn == "unknown-as":
        number = None
    elif asn.startswith("as") and asn[2:].isdigit() and asn[2:].isascii():
        number = int(asn[2:])
    else:
        raise Refused(f"--vantage autonomous system {asn!r} is not asN or unknown-as")
    return Vantage(provider, region, number, trust_class)


def read_hosts(raw: bytes) -> tuple[list[str], list[str]]:
    """(hosts to dial, hosts pkgtrust rejected), read through `hostevidence.document`. Malformed input is `Refused`."""
    try:
        inventory = json.loads(raw)
    except (UnicodeDecodeError, json.JSONDecodeError) as failure:
        raise Refused(f"the host list is not JSON: {failure}") from None
    if not isinstance(inventory, dict):
        raise Refused(f"the host list is a JSON {type(inventory).__name__}, not an object")
    try:
        result = hostevidence.document(inventory, EntryStore(), {})
    except ValueError as failure:
        raise Refused(f"the host list is not {hostevidence.INPUT_SCHEMA}: {failure}") from None
    except (AttributeError, TypeError, KeyError) as failure:
        raise Refused(
            f"the host list is malformed {hostevidence.INPUT_SCHEMA} "
            f"(hosts and rejected must be lists of objects): {type(failure).__name__}: {failure}"
        ) from None
    dial = [str(row["host"]) for row in result["hosts"]]
    rejected: list[str] = []
    for item in result["skipped"]:
        # An IP literal has no CT name history, but it is a place a handshake can go; a rejected host is not.
        (dial if item["reason"] == "ip literal" else rejected).append(str(item["host"]))
    return dial, rejected


def _key(host: str, port: int) -> tuple[str, int]:
    return (host.strip().lower().removesuffix("."), port)


def run(
    hosts: Sequence[str],
    rejected: Sequence[str],
    *,
    vantage: Vantage,
    resolver: Resolver,
    transport: Transport,
    port: int = 443,
    timeout: float = endpoint.DEFAULT_TIMEOUT,
    clock: Clock = _utc_now,
) -> dict[str, Any]:
    """One `ObservationRun` over `hosts`, plus a `skipped` row per rejected host, as a host-chain document."""
    observation = ObservationRun(
        resolver, transport, vantage, path_id=PATH_ID, timeout=timeout, clock=clock
    )
    observation.observe_all(hosts, port)
    rows: dict[tuple[str, int], EndpointObservation] = dict(observation.seen)
    stamp = clock().astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    for host in rejected:
        rows.setdefault(
            _key(host, port),
            EndpointObservation(
                host=host,
                port=port,
                status="skipped",
                detail="not dialled: rejected by pkgtrust",
                started_utc=stamp,
                duration_ms=0,
                path_id=PATH_ID,
                vantage=vantage.label(),
            ),
        )
    return endpoint.document(rows.values())


def main(
    argv: list[str] | None = None,
    *,
    resolver: Resolver = SystemResolver,
    transport: Transport | None = None,
    clock: Clock = _utc_now,
) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--vantage", help="where this run happens: TRUSTCLASS:PROVIDER:REGION:asN")
    parser.add_argument("--hosts", type=pathlib.Path, help="a pkgtrust.hosts/1 file")
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=endpoint.DEFAULT_TIMEOUT)
    arguments = parser.parse_args(argv)
    try:
        missing = [
            name
            for name, value in (("--vantage", arguments.vantage), ("--hosts", arguments.hosts))
            if not value
        ]
        if missing:
            raise Refused(
                f"{' and '.join(missing)} not given; this driver dials real hosts and runs only when "
                "the owner names both the vantage and the host list (there is no default for either)"
            )
        vantage = parse_vantage(arguments.vantage)
        target = arguments.out.resolve()
        if _ROOT in target.parents:
            raise Refused("--out is inside the repository; write scratch output elsewhere")
        try:
            raw = arguments.hosts.read_bytes()
        except OSError as failure:
            raise Refused(f"cannot read the host list: {failure}") from None
        dial, rejected = read_hosts(raw)
        try:
            doc = run(
                dial,
                rejected,
                vantage=vantage,
                resolver=resolver,
                transport=transport if transport is not None else DirectTransport(),
                port=arguments.port,
                timeout=arguments.timeout,
                clock=clock,
            )
        except ObservationError as failure:
            raise Refused(str(failure)) from None
    except Refused as failure:
        print(f"refused: {failure}", file=sys.stderr)
        return 2
    problems = endpoint.validate(doc)
    if problems:
        for problem in problems:
            print(f"invalid: {problem}", file=sys.stderr)
        return 1
    descriptor, temporary = tempfile.mkstemp(dir=target.parent, suffix=".tmp")
    with os.fdopen(descriptor, "wb") as handle:
        handle.write(endpoint.render(doc).encode("ascii"))
    os.replace(temporary, target)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
