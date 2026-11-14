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
from types import SimpleNamespace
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

# `ssl.SSLSocket.get_unverified_chain` exists from Python 3.13; the observer refuses to run without it
# (`_require_chain_capture`), so a test that runs an observation is skipped on an older interpreter.
needs_chain_capture = pytest.mark.skipif(
    not hasattr(ssl.SSLSocket, "get_unverified_chain"),
    reason="ssl.SSLSocket.get_unverified_chain needs Python 3.13 or newer",
)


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


@needs_chain_capture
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


@needs_chain_capture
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


@needs_chain_capture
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


@needs_chain_capture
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


@needs_chain_capture
def test_a_peer_that_never_answers_is_a_timeout() -> None:
    with raw_server("silent") as port:
        run = ObservationRun(loopback, DirectTransport(), VANTAGE, clock=fixed_clock, timeout=0.4)
        result = run.observe("host.test", port)
    assert result.status == "timeout"


@needs_chain_capture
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


@needs_chain_capture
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


@needs_chain_capture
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


@needs_chain_capture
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


def test_the_six_statuses_are_pinned_in_order() -> None:
    """The contract trustatlas reads: five statuses its roadmap names, and `limit`, ratified as the sixth.

    PORTFOLIO.md section 9 item 15 ("Transparency and endpoints, round 2") records the artifact name
    `certledger.host-chain/1` as ratified with the sixth status `limit`. Adding, removing or renaming a status is
    a schema change: it needs a `/2`, not an edit here.
    """
    assert endpoint.SCHEMA == "certledger.host-chain/1"
    assert endpoint.STATUSES == ("captured", "refused", "timeout", "no_tls", "skipped", "limit")


def _captured_row() -> dict[str, Any]:
    """A well-formed captured row over a real certificate, so its SPKI digest is recomputable."""
    _, ca = make_ca()
    der = ca.public_bytes(serialization.Encoding.DER)
    return {
        "host": "h.test",
        "port": 443,
        "status": "captured",
        "peer_asserted": True,
        "tls_verified": False,
        "path_id": "tls-observe",
        "vantage": "local/test",
        "started_utc": NOW,
        "duration_ms": 12,
        "peer_address": "127.0.0.1",
        "tls_version": "TLSv1.3",
        "chain_length": 1,
        "embedded_sct_log_ids": [],
        "certificates": [
            {
                "position": 0,
                "der_b64": base64.b64encode(der).decode(),
                "sha256": hashlib.sha256(der).hexdigest(),
                "spki_sha256": spki_sha256(der),
            }
        ],
    }


def _refused_row() -> dict[str, Any]:
    return {
        "host": "closed.test",
        "port": 443,
        "status": "refused",
        "peer_asserted": True,
        "tls_verified": False,
        "path_id": "tls-observe",
        "vantage": "local/test",
        "started_utc": NOW,
        "duration_ms": 3,
        "detail": "ConnectionRefusedError: [Errno 111] Connection refused",
    }


def _wrap(*rows: Any) -> dict[str, Any]:
    return {"schema": endpoint.SCHEMA, "limits": list(endpoint.LIMITS), "rows": list(rows)}


def _with_certificate(row: dict[str, Any], **changes: Any) -> dict[str, Any]:
    return {**row, "certificates": [{**row["certificates"][0], **changes}]}


def _without(row: dict[str, Any], key: str) -> dict[str, Any]:
    return {name: value for name, value in row.items() if name != key}


GARBAGE = base64.b64encode(b"abc").decode()

# (id, a function of `x` - a well-formed captured row `x.c` and a well-formed refused row `x.r` - returning a
# document, the fragment one of the problems must contain). Each is a way a hostile or broken producer could mislead the join.
HOSTILE: list[tuple[str, Any, str]] = [
    ("not-a-mapping", lambda x: [x.c], "not an object"),
    ("wrong-schema", lambda x: {**_wrap(x.c), "schema": "host-chain/1"}, "not 'certledger"),
    ("rows-not-a-list", lambda x: {**_wrap(x.c), "rows": "nope"}, "rows is not a list"),
    ("no-limits", lambda x: _without(_wrap(x.c), "limits"), "limits"),
    ("unknown-doc-key", lambda x: {**_wrap(x.c), "trusted": True}, "unknown document key"),
    ("row-not-object", lambda x: _wrap(x.c["host"]), "not an object"),
    ("unknown-status", lambda x: _wrap({**x.c, "status": "trusted"}), "not one of"),
    ("unhashable-status", lambda x: _wrap({**x.c, "status": ["captured"]}), "not one of"),
    ("verified-claim", lambda x: _wrap({**x.c, "tls_verified": True}), "peer_asserted"),
    ("unknown-row-key", lambda x: _wrap({**x.c, "trusted": True}), "unknown key 'trusted'"),
    ("host-not-str", lambda x: _wrap({**x.c, "host": 7}), "host is not a string"),
    ("empty-host-dialled", lambda x: _wrap({**x.r, "host": ""}), "host is not a string"),
    ("port-bool", lambda x: _wrap({**x.c, "port": True}), "port True"),
    ("port-range", lambda x: _wrap({**x.c, "port": 70000}), "port 70000"),
    ("no-path", lambda x: _wrap(_without(x.c, "path_id")), "receipt field path_id"),
    ("no-vantage", lambda x: _wrap({**x.c, "vantage": ""}), "receipt field vantage"),
    ("bad-time", lambda x: _wrap({**x.c, "started_utc": "2026-13-40T00:00:00Z"}), "started_utc"),
    ("local-time", lambda x: _wrap({**x.c, "started_utc": "2026-11-13T00:00:00"}), "started_utc"),
    ("negative-duration", lambda x: _wrap({**x.c, "duration_ms": -1}), "duration_ms"),
    ("captured-no-bytes", lambda x: _wrap({**x.c, "certificates": []}), "without retained"),
    ("captured-cert-dict", lambda x: _wrap({**x.c, "certificates": {"0": 1}}), "not a list"),
    (
        "digest-mismatch",
        lambda x: _wrap(_with_certificate(x.c, sha256="0" * 64)),
        "sha256 does not match",
    ),
    (
        "spki-forged",
        lambda x: _wrap(_with_certificate(x.c, spki_sha256="0" * 64)),
        "spki_sha256",
    ),
    (
        "spki-on-unframed-bytes",
        lambda x: _wrap(
            _with_certificate(
                x.c,
                der_b64=GARBAGE,
                sha256=hashlib.sha256(b"abc").hexdigest(),
                spki_sha256="0" * 64,
            )
        ),
        "spki_sha256",
    ),
    ("empty-bytes", lambda x: _wrap(_with_certificate(x.c, der_b64="")), "no raw bytes"),
    ("not-base64", lambda x: _wrap(_with_certificate(x.c, der_b64="!!!!")), "not base64"),
    ("der-not-str", lambda x: _wrap(_with_certificate(x.c, der_b64=123)), "der_b64"),
    (
        "der-oversize",
        lambda x: _wrap(_with_certificate(x.c, der_b64="A" * (endpoint._MAX_B64 + 4))),
        "size limit",
    ),
    ("position-gap", lambda x: _wrap(_with_certificate(x.c, position=1)), "out of order"),
    ("position-bool", lambda x: _wrap(_with_certificate(x.c, position=False)), "out of order"),
    ("cert-extra-key", lambda x: _wrap(_with_certificate(x.c, trusted=True)), "unknown keys"),
    ("length-lies", lambda x: _wrap({**x.c, "chain_length": 2}), "chain_length 2"),
    ("captured-no-peer", lambda x: _wrap(_without(x.c, "peer_address")), "peer_address"),
    ("sct-not-hex", lambda x: _wrap({**x.c, "embedded_sct_log_ids": ["zz"]}), "log IDs"),
    (
        "too-many-certificates",
        lambda x: _wrap(
            {
                **x.c,
                "certificates": x.c["certificates"] * (endpoint.MAX_CERTIFICATES + 1),
                "chain_length": endpoint.MAX_CERTIFICATES + 1,
            }
        ),
        "at most",
    ),
    (
        "refused-with-bytes",
        lambda x: _wrap({**x.r, "certificates": x.c["certificates"]}),
        "not captured",
    ),
    ("refused-no-reason", lambda x: _wrap(_without(x.r, "detail")), "must say why"),
    ("refused-with-length", lambda x: _wrap({**x.r, "chain_length": 2}), "no chain to count"),
    ("limit-no-length", lambda x: _wrap({**x.r, "status": "limit"}), "limit row must carry"),
    (
        "skipped-dialled",
        lambda x: _wrap({**x.r, "status": "skipped", "peer_address": "127.0.0.1"}),
        "never dialled",
    ),
    ("tls-version-empty", lambda x: _wrap({**x.c, "tls_version": ""}), "tls_version is present"),
    ("length-zero", lambda x: _wrap({**x.r, "status": "limit", "chain_length": 0}), "positive"),
    (
        "refused-with-scts",
        lambda x: _wrap({**x.r, "embedded_sct_log_ids": []}),
        "embedded_sct_log_ids but is not captured",
    ),
    ("duplicate-host", lambda x: _wrap(x.c, {**x.r, "host": "H.test."}), "one handshake per host"),
]


def test_validate_accepts_well_formed_rows_of_every_status() -> None:
    captured, refused = _captured_row(), _refused_row()
    others = [
        {**refused, "host": f"{status}.test", "status": status}
        for status in ("refused", "timeout", "no_tls")
    ]
    skipped = {**refused, "host": "", "status": "skipped", "detail": "not queried: empty"}
    limit = {**refused, "host": "big.test", "status": "limit", "chain_length": 40}
    assert endpoint.validate(_wrap(captured, *others, skipped, limit)) == []


@pytest.mark.parametrize(("case", "build", "fragment"), HOSTILE, ids=[item[0] for item in HOSTILE])
def test_validate_refuses_each_hostile_or_malformed_shape_without_raising(
    case: str, build: Any, fragment: str
) -> None:
    """A captured row without its raw bytes is the case trustatlas named; every other shape is refused too."""
    problems = endpoint.validate(build(SimpleNamespace(c=_captured_row(), r=_refused_row())))
    assert any(fragment in problem for problem in problems), (case, problems)


@needs_chain_capture
def test_observe_refuses_a_port_no_row_could_carry() -> None:
    with pytest.raises(endpoint.ObservationError, match="port"):
        endpoint.observe(
            "host.test", port=0, resolver=loopback, transport=DirectTransport(), vantage=VANTAGE
        )


def test_the_example_in_the_schema_document_validates_and_lists_every_status() -> None:
    """`docs/host-chain-1.md` is the schema in prose; its example must stay a document `validate` accepts."""
    text = (Path(__file__).parent.parent / "docs" / "host-chain-1.md").read_text(encoding="utf-8")
    example = text.split("```json\n", 1)[1].split("\n```", 1)[0]
    doc = json.loads(example)
    assert endpoint.validate(doc) == []
    assert {row["status"] for row in doc["rows"]} >= {"captured", "refused", "limit"}
    for status in endpoint.STATUSES:
        assert f"| `{status}` |" in text, status


def test_an_interpreter_without_get_unverified_chain_is_refused_loudly_before_any_dial(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """D1 finding 9: `SSLSocket.get_unverified_chain` exists from Python 3.13, and `requires-python` admits 3.12.

    Without it the whole chain cannot be captured, and a leaf-only row would present a truncated chain as the
    peer's chain, which the module refuses to do. So the missing capability is the library's own
    `ObservationError`, raised before the name is resolved or a socket is opened, never an `AttributeError`
    out of a function documented to raise only for a caller's mistake.
    """
    monkeypatch.delattr(ssl.SSLSocket, "get_unverified_chain", raising=False)
    dialled: list[str] = []

    def resolver(host: str) -> str:
        dialled.append(host)
        return "127.0.0.1"

    with pytest.raises(endpoint.ObservationError, match="get_unverified_chain"):
        endpoint.observe(
            "host.test",
            port=1,
            resolver=resolver,
            transport=DirectTransport(),
            vantage=VANTAGE,
        )
    with pytest.raises(endpoint.ObservationError, match=r"3\.13"):
        ObservationRun(resolver, DirectTransport(), VANTAGE)
    assert dialled == []
