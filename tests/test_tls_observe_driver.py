"""`cl.tls-observe-driver`: the CLI that turns a `pkgtrust.hosts/1` file into `certledger.host-chain/1`.

Every connection in this file goes to 127.0.0.1 and to a listener this file starts; the resolver is injected
and maps every name to the loopback address. The refusal tests inject a resolver and a transport that fail the
test if they are ever called, which is how "dials nothing" is pinned.
"""

from __future__ import annotations

import contextlib
import datetime
import importlib.util
import json
import socket
import ssl
import sys
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from conftest import make_ca, make_leaf, pem_of
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from certledger import endpoint

TOOL = Path(__file__).resolve().parents[1] / "tools" / "tls_observe.py"
VANTAGE = "local:test:loopback:unknown-as"
capture = pytest.mark.skipif(
    not hasattr(ssl.SSLSocket, "get_unverified_chain"),
    reason="SSLSocket.get_unverified_chain is Python 3.13+; endpoint refuses to capture without it",
)


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location("tls_observe_tool", TOOL)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


tool = _load()


def loopback(host: str) -> str:
    return "127.0.0.1"


def fixed_clock() -> datetime.datetime:
    return datetime.datetime(2026, 11, 14, tzinfo=datetime.UTC)


def forbidden_resolver(host: str) -> str:
    raise AssertionError(f"resolved {host!r}: the driver must not reach the network here")


class ForbiddenTransport:
    def connect(self, address: str, port: int, timeout: float) -> socket.socket:
        raise AssertionError(
            f"dialled {address}:{port}: the driver must not reach the network here"
        )


class CountingTransport:
    """The package's direct transport, counting dials, and refusing any address but the loopback one."""

    def __init__(self) -> None:
        from certledger import DirectTransport

        self.inner = DirectTransport()
        self.dials: list[tuple[str, int]] = []

    def connect(self, address: str, port: int, timeout: float) -> socket.socket:
        assert address == "127.0.0.1", f"refusing to dial {address}"
        self.dials.append((address, port))
        return self.inner.connect(address, port, timeout)


@contextmanager
def tls_server(
    tmp_path: Path, chain: list[x509.Certificate], key: ec.EllipticCurvePrivateKey
) -> Iterator[tuple[int, list[int]]]:
    """A TLS listener on 127.0.0.1 presenting `chain`; yields (port, one entry per accepted connection)."""
    cert_path, key_path = tmp_path / "chain.pem", tmp_path / "key.pem"
    cert_path.write_bytes(b"".join(pem_of(item) for item in chain))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(certfile=str(cert_path), keyfile=str(key_path))
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(8)
    listener.settimeout(0.2)
    accepted: list[int] = []
    stop = threading.Event()

    def serve() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except (TimeoutError, OSError):
                continue
            accepted.append(1)
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(1)
                    with contextlib.suppress(OSError):
                        tls.recv(1)
            except (ssl.SSLError, OSError):
                pass

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1], accepted
    finally:
        stop.set()
        thread.join(timeout=3)
        listener.close()


@pytest.fixture(scope="module")
def pki() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate]:
    ca_key, ca_cert = make_ca()
    leaf_key, leaf_cert = make_leaf(ca_key, ca_cert, "host.test")
    return leaf_key, leaf_cert, ca_cert


def hosts_file(tmp_path: Path, hosts: list[str], rejected: list[str] | None = None) -> Path:
    path = tmp_path / "hosts.json"
    path.write_text(
        json.dumps(
            {
                "schema": "pkgtrust.hosts/1",
                "hosts": [{"host": host} for host in hosts],
                "rejected": rejected or [],
            }
        )
    )
    return path


def forbidden_main(argv: list[str]) -> int:
    result: int = tool.main(argv, resolver=forbidden_resolver, transport=ForbiddenTransport())
    return result


def test_the_driver_refuses_to_run_without_a_named_vantage_and_host_list(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """The named test: no vantage, no host list, or neither - exit non-zero, dial nothing, write nothing."""
    hosts = hosts_file(tmp_path, ["host.test"])
    out = tmp_path / "out.json"
    cases = [
        ["--hosts", str(hosts), "--out", str(out)],
        ["--vantage", VANTAGE, "--out", str(out)],
        ["--out", str(out)],
        ["--vantage", "", "--hosts", str(hosts), "--out", str(out)],
    ]
    for argv in cases:
        assert forbidden_main(argv) != 0, argv
        error = capsys.readouterr().err
        assert error.startswith("refused:"), error
        assert "Traceback" not in error
        assert not out.exists()
    assert forbidden_main(["--vantage", VANTAGE, "--out", str(out)]) == 2
    assert "--hosts" in capsys.readouterr().err
    assert forbidden_main(["--hosts", str(hosts), "--out", str(out)]) == 2
    assert "--vantage" in capsys.readouterr().err
    assert forbidden_main(["--out", str(out)]) == 2
    assert "--vantage and --hosts" in capsys.readouterr().err


@pytest.mark.parametrize(
    "vantage",
    [
        "local",
        "local:test:loopback",
        "nowhere:test:loopback:as1",
        "local:test:loopback:as1x",
        "local::r:as1",
    ],
)
def test_a_malformed_vantage_is_refused_before_anything_is_dialled(
    tmp_path: Path, vantage: str, capsys: pytest.CaptureFixture[str]
) -> None:
    hosts = hosts_file(tmp_path, ["host.test"])
    out = tmp_path / "out.json"
    assert forbidden_main(["--vantage", vantage, "--hosts", str(hosts), "--out", str(out)]) == 2
    assert capsys.readouterr().err.startswith("refused: --vantage")
    assert not out.exists()


def test_the_vantage_label_round_trips() -> None:
    for label in ("local:home:eu-west:as64496", "hosted:cloud:us-east:unknown-as"):
        assert tool.parse_vantage(label).label() == label


@pytest.mark.parametrize(
    "content",
    [
        b"",
        b"not json",
        b"\xff\xfe",
        b"[]",
        b'"pkgtrust.hosts/1"',
        b'{"schema": "pkgtrust.hosts/2", "hosts": []}',
        b'{"hosts": [{"host": "host.test"}]}',
        b'{"schema": "pkgtrust.hosts/1", "hosts": 5}',
        b'{"schema": "pkgtrust.hosts/1", "hosts": ["host.test"]}',
        b'{"schema": "pkgtrust.hosts/1", "hosts": [], "rejected": 7}',
    ],
)
def test_a_malformed_host_list_is_refused_with_a_clear_error(
    tmp_path: Path, content: bytes, capsys: pytest.CaptureFixture[str]
) -> None:
    hosts = tmp_path / "hosts.json"
    hosts.write_bytes(content)
    out = tmp_path / "out.json"
    assert forbidden_main(["--vantage", VANTAGE, "--hosts", str(hosts), "--out", str(out)]) == 2
    error = capsys.readouterr().err
    assert error.startswith("refused: the host list"), error
    assert "Traceback" not in error
    assert not out.exists()


def test_a_missing_host_list_and_an_out_path_in_the_repository_are_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    out = tmp_path / "out.json"
    missing = tmp_path / "absent.json"
    assert forbidden_main(["--vantage", VANTAGE, "--hosts", str(missing), "--out", str(out)]) == 2
    assert capsys.readouterr().err.startswith("refused: cannot read the host list")
    inside = TOOL.parents[1] / "should-not-exist.json"
    hosts = hosts_file(tmp_path, ["host.test"])
    assert forbidden_main(["--vantage", VANTAGE, "--hosts", str(hosts), "--out", str(inside)]) == 2
    assert "inside the repository" in capsys.readouterr().err
    assert not inside.exists()


def run_tool(hosts: Path, out: Path, port: int, transport: Any) -> int:
    result: int = tool.main(
        [
            "--vantage",
            VANTAGE,
            "--hosts",
            str(hosts),
            "--out",
            str(out),
            "--port",
            str(port),
            "--timeout",
            "3",
        ],
        resolver=loopback,
        transport=transport,
        clock=fixed_clock,
    )
    return result


@capture
def test_a_duplicate_host_gives_exactly_one_handshake(
    tmp_path: Path, pki: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate]
) -> None:
    key, leaf, ca = pki
    hosts = hosts_file(tmp_path, ["host.test", "host.test", "HOST.test.", " host.test"])
    out = tmp_path / "out.json"
    transport = CountingTransport()
    with tls_server(tmp_path, [leaf, ca], key) as (port, accepted):
        assert run_tool(hosts, out, port, transport) == 0
    assert len(transport.dials) == 1
    assert len(accepted) == 1, "the listener saw exactly one connection"
    rows = json.loads(out.read_text())["rows"]
    assert len(rows) == 1
    assert rows[0]["status"] == "captured"


@capture
def test_the_written_artifact_validates_and_is_byte_stable(
    tmp_path: Path, pki: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate]
) -> None:
    key, leaf, ca = pki
    hosts = hosts_file(tmp_path, ["host.test", "bad host", "nope.test"], rejected=["nope.test"])
    out = tmp_path / "out.json"
    with tls_server(tmp_path, [leaf, ca], key) as (port, accepted):
        assert run_tool(hosts, out, port, CountingTransport()) == 0
    assert len(accepted) == 1, "the hostile name and the rejected host were never dialled"
    raw = out.read_bytes()
    doc = json.loads(raw)
    assert endpoint.validate(doc) == []
    assert doc["schema"] == endpoint.SCHEMA
    assert raw == endpoint.render(doc).encode("ascii"), "byte-stable under a round trip"
    assert raw.endswith(b"\n")
    assert raw.isascii()
    by_host = {row["host"]: row for row in doc["rows"]}
    assert [row["host"] for row in doc["rows"]] == sorted(by_host)
    assert by_host["host.test"]["status"] == "captured"
    assert by_host["host.test"]["vantage"] == VANTAGE
    assert by_host["host.test"]["path_id"] == "tls-observe-driver"
    assert by_host["host.test"]["started_utc"] == "2026-11-14T00:00:00Z"
    assert by_host["bad host"]["status"] == "skipped"
    assert by_host["nope.test"]["status"] == "skipped"
    assert by_host["nope.test"]["detail"] == "not dialled: rejected by pkgtrust"
    assert "peer_address" not in by_host["nope.test"]
    assert "trusted" not in raw.decode("ascii").lower()


@capture
def test_an_invalid_document_is_not_written(
    tmp_path: Path,
    pki: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate],
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    key, leaf, ca = pki
    hosts = hosts_file(tmp_path, ["host.test"])
    out = tmp_path / "out.json"
    monkeypatch.setattr(tool.endpoint, "validate", lambda _doc: ["planted problem"])
    with tls_server(tmp_path, [leaf, ca], key) as (port, _):
        assert run_tool(hosts, out, port, CountingTransport()) == 1
    assert "invalid: planted problem" in capsys.readouterr().err
    assert not out.exists()
