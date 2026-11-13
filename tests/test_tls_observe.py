"""`cl.tls-observe`: capturing what a host presents, offline, against listeners on the loopback address.

Every connection in this file goes to 127.0.0.1 and to a server this file starts. Nothing reaches a third-party
host, and no test here is evidence about any real site: the certificates are throwaway material generated per
session. What the tests pin is the contract - raw bytes retained, peer order kept, everything marked
peer-asserted, one handshake per host per run, and hostile or failing peers ending as recorded statuses.
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import json
import socket
import ssl
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
from asn1core import spki_sha256
from conftest import make_ca, make_leaf, pem_of
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from certledger import DirectTransport, endpoint
from certledger.endpoint import ObservationRun
from certledger.path import TrustClass, Vantage

VANTAGE = Vantage("local", "test", None, TrustClass.LOCAL)
SCT_EXTENSION = x509.ObjectIdentifier("1.3.6.1.4.1.11129.2.4.2")
NOW = "2026-11-13T00:00:00Z"


def loopback(host: str) -> str:
    return "127.0.0.1"


def fixed_clock():  # type: ignore[no-untyped-def]
    import datetime

    return datetime.datetime(2026, 11, 13, tzinfo=datetime.UTC)


@dataclass
class Served:
    port: int
    ders: list[bytes]
    accepted: list[int]


@contextmanager
def tls_server(
    tmp_path: Path, chain: list[x509.Certificate], key: ec.EllipticCurvePrivateKey
) -> Iterator[Served]:
    """A TLS listener on 127.0.0.1 that presents `chain` in the order given and then hangs up."""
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
    served = Served(
        listener.getsockname()[1],
        [item.public_bytes(serialization.Encoding.DER) for item in chain],
        [],
    )
    stop = threading.Event()

    def run() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except (TimeoutError, OSError):
                continue
            served.accepted.append(1)
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    tls.settimeout(1)
                    with contextlib.suppress(OSError):
                        tls.recv(1)
            except (ssl.SSLError, OSError):
                pass

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield served
    finally:
        stop.set()
        thread.join(timeout=3)
        listener.close()


@contextmanager
def raw_server(behaviour: str) -> Iterator[int]:
    """A listener that is not TLS (`garbage`) or never answers (`silent`)."""
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    listener.settimeout(0.2)
    stop = threading.Event()
    held: list[socket.socket] = []

    def run() -> None:
        while not stop.is_set():
            try:
                conn, _ = listener.accept()
            except (TimeoutError, OSError):
                continue
            if behaviour == "garbage":
                try:
                    conn.recv(1024)
                    conn.sendall(b"HTTP/1.1 400 Bad Request\r\n\r\nthis is not TLS\r\n")
                finally:
                    conn.close()
            else:
                held.append(conn)

    thread = threading.Thread(target=run, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(timeout=3)
        for conn in held:
            conn.close()
        listener.close()


@pytest.fixture(scope="module")
def pki() -> tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate]:
    ca_key, ca_cert = make_ca()
    leaf_key, leaf_cert = make_leaf(ca_key, ca_cert, "host.test")
    return leaf_key, leaf_cert, ca_cert


def run_for(transport: DirectTransport | None = None) -> ObservationRun:
    return ObservationRun(
        loopback, transport or DirectTransport(), VANTAGE, clock=fixed_clock, timeout=3.0
    )


def test_the_presented_chain_carries_the_peer_assertion(
    tmp_path: Path, pki: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate]
) -> None:
    """The named test: a captured row keeps raw DER in the peer's order and says it verified nothing."""
    key, leaf, ca = pki
    with tls_server(tmp_path, [leaf, ca], key) as served:
        result = run_for().observe("host.test", served.port)
    assert result.status == "captured", result.detail
    assert result.peer_address == "127.0.0.1"
    assert [item.der for item in result.certificates] == served.ders
    assert [item.position for item in result.certificates] == [0, 1]
    for item in result.certificates:
        assert item.sha256 == hashlib.sha256(item.der).hexdigest()
        assert item.spki_sha256 == spki_sha256(item.der)
    assert result.chain_length == 2
    assert result.embedded_sct_log_ids == ()
    row = result.row()
    assert row["peer_asserted"] is True
    assert row["tls_verified"] is False
    assert row["started_utc"] == NOW
    doc = endpoint.document([result])
    assert endpoint.validate(doc) == []
    assert doc["schema"] == "certledger.host-chain/1"
    text = endpoint.render(doc)
    assert "trusted" not in text.lower()
    assert text == endpoint.render(json.loads(text)), "byte-stable under a round trip"


def test_one_handshake_per_host_per_run(
    tmp_path: Path, pki: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate]
) -> None:
    key, leaf, ca = pki
    with tls_server(tmp_path, [leaf, ca], key) as served:
        run = run_for()
        results = run.observe_all(["host.test", "HOST.test.", "host.test"], served.port)
        again = run.observe("host.test", served.port)
    assert run.handshakes == 1
    assert len(served.accepted) == 1, "the server saw exactly one connection"
    assert results[0] is results[1] is results[2] is again
    assert results[0].status == "captured"


@pytest.mark.parametrize(
    "host",
    ["", "bad host", "x" * 300, "a\x00b.test", "has/slash.test", "user@host.test"],
)
def test_a_hostile_name_is_skipped_with_a_reason_and_never_dialled(host: str) -> None:
    class Forbidden:
        def connect(self, address: str, port: int, timeout: float) -> socket.socket:
            raise AssertionError("a refused name must not reach the network")

    run = ObservationRun(loopback, Forbidden(), VANTAGE, clock=fixed_clock)
    result = run.observe(host)
    assert result.status == "skipped"
    assert result.detail is not None
    assert result.certificates == ()


def test_a_closed_port_is_refused_and_a_non_tls_peer_is_no_tls() -> None:
    free = socket.socket()
    free.bind(("127.0.0.1", 0))
    port = free.getsockname()[1]
    free.close()
    assert run_for().observe("host.test", port).status == "refused"
    with raw_server("garbage") as garbage_port:
        result = run_for().observe("host.test", garbage_port)
    assert result.status == "no_tls"
    assert result.peer_address == "127.0.0.1"
    assert result.certificates == ()


def test_a_peer_that_never_answers_is_a_timeout() -> None:
    with raw_server("silent") as port:
        run = ObservationRun(loopback, DirectTransport(), VANTAGE, clock=fixed_clock, timeout=0.4)
        result = run.observe("host.test", port)
    assert result.status == "timeout"


def test_a_connection_that_reached_another_address_is_refused_by_the_assertion() -> None:
    """The transport's own check, surfaced as a status: asked for 127.0.0.1, connected to 127.0.0.2."""

    def lying(address: str, port: int, timeout: float) -> socket.socket:
        return socket.create_connection(("127.0.0.2", port), timeout=timeout)

    listener = socket.socket()
    listener.bind(("127.0.0.2", 0))
    listener.listen(1)
    try:
        run = run_for(DirectTransport(dial=lying))
        result = run.observe("host.test", listener.getsockname()[1])
    finally:
        listener.close()
    assert result.status == "refused"
    assert result.detail is not None
    assert "redirected" in result.detail or "assertion" in result.detail


def test_more_certificates_than_the_limit_ends_as_a_recorded_limit(
    tmp_path: Path,
    pki: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key, leaf, ca = pki
    monkeypatch.setattr(endpoint, "MAX_CERTIFICATES", 1)
    with tls_server(tmp_path, [leaf, ca], key) as served:
        result = run_for().observe("host.test", served.port)
    assert result.status == "limit"
    assert result.chain_length == 2
    assert result.certificates == ()
    assert endpoint.validate(endpoint.document([result])) == []


def test_an_oversize_certificate_ends_as_a_recorded_limit(
    tmp_path: Path,
    pki: tuple[ec.EllipticCurvePrivateKey, x509.Certificate, x509.Certificate],
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    key, leaf, ca = pki
    monkeypatch.setattr(endpoint, "MAX_CERTIFICATE_BYTES", 100)
    with tls_server(tmp_path, [leaf, ca], key) as served:
        result = run_for().observe("host.test", served.port)
    assert result.status == "limit"
    assert "octets" in (result.detail or "")


def test_the_embedded_sct_list_of_the_leaf_is_listed_by_log_id(tmp_path: Path) -> None:
    """RFC 6962 section 3.3: the extension holds an OCTET STRING that holds the `SignedCertificateTimestampList`."""
    ca_key, ca_cert = make_ca()
    key = ec.generate_private_key(ec.SECP256R1())
    log_id = bytes(range(32))
    one_sct = (
        bytes([0]) + log_id + (1).to_bytes(8, "big") + b"\x00\x00" + b"\x04\x03" + b"\x00\x02ab"
    )
    sct_list = len(one_sct).to_bytes(2, "big") + one_sct
    sct_list = len(sct_list).to_bytes(2, "big") + sct_list
    inner = b"\x04" + bytes([len(sct_list)]) + sct_list  # an OCTET STRING holding the list
    import datetime

    from cryptography.hazmat.primitives import hashes

    now = datetime.datetime.now(datetime.UTC)
    leaf = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "host.test")]))
        .issuer_name(ca_cert.subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.UnrecognizedExtension(SCT_EXTENSION, inner), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    with tls_server(tmp_path, [leaf, ca_cert], key) as served:
        result = run_for().observe("host.test", served.port)
    assert result.status == "captured", result.detail
    assert result.embedded_sct_log_ids == (log_id.hex(),)


def test_validate_refuses_a_captured_row_without_its_raw_bytes_and_every_other_malformed_shape() -> (
    None
):
    good: dict[str, Any] = {
        "host": "h.test",
        "port": 443,
        "status": "captured",
        "peer_asserted": True,
        "tls_verified": False,
        "certificates": [
            {
                "position": 0,
                "der_b64": base64.b64encode(b"abc").decode(),
                "sha256": hashlib.sha256(b"abc").hexdigest(),
                "spki_sha256": None,
            }
        ],
    }

    def wrap(row: dict[str, Any]) -> dict[str, Any]:
        return {"schema": endpoint.SCHEMA, "rows": [row]}

    assert endpoint.validate(wrap(good)) == []
    assert endpoint.validate({"schema": "other/1", "rows": []})
    assert endpoint.validate({"schema": endpoint.SCHEMA, "rows": "nope"})
    assert any(
        "without retained" in p for p in endpoint.validate(wrap({**good, "certificates": []}))
    )
    assert any(
        "sha256 does not match" in p
        for p in endpoint.validate(
            wrap({**good, "certificates": [{**good["certificates"][0], "sha256": "0" * 64}]})
        )
    )
    assert any(
        "no raw bytes" in p
        for p in endpoint.validate(
            wrap({**good, "certificates": [{**good["certificates"][0], "der_b64": ""}]})
        )
    )
    assert any("not one of" in p for p in endpoint.validate(wrap({**good, "status": "trusted"})))
    assert any(
        "peer_asserted" in p for p in endpoint.validate(wrap({**good, "tls_verified": True}))
    )
    assert any("not captured" in p for p in endpoint.validate(wrap({**good, "status": "refused"})))
    assert any(
        "out of order" in p
        for p in endpoint.validate(
            wrap({**good, "certificates": [{**good["certificates"][0], "position": 1}]})
        )
    )
