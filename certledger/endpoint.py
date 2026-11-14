"""`cl.tls-observe`: what a host presents, captured once, retained as raw bytes, and claimed as nothing more.

PORTFOLIO.md section 9 item 15 settled where chain capture lives: **here, in certledger's transport layer**.
trustatlas joins captured chains against trust stores (`ta.host_chain_in`, `ta.host_reach`) and never connects
to a host. This module is the capture half and the artifact `certledger.host-chain/1` that the join reads. The
code in this file is offline by construction: the one function that touches a socket takes the `Resolver` and
`Transport` the rest of the package already injects, and every test runs it against a listener on the loopback
address. **Nothing here has been pointed at a third-party host.** A live run is the owner's decision.

What an observation is, and is not. The handshake runs with certificate verification *off* and no trust store
loaded: the point is to record what the peer presented, including a chain no store would accept, and loading a
store would turn a record into a verdict. So everything in a row is *peer-asserted* (trust model L1): the
chain, its order and its embedded SCT list are what the peer said, not facts about the host. The row says
`tls_verified: false` and `peer_asserted: true` so no consumer can mistake it for an authenticated answer, and
the word "trusted" appears nowhere in the artifact. The one thing that is asserted by *this* process and not by
the peer is the address: `Transport.connect` proves the socket reached the address that was chosen, and the row
repeats it after the TLS layer is up, where a proxy that re-originated the connection would show itself (the
same two checks `FetchPath` makes).

Rules the portfolio set, enforced here:

- **One TLS handshake per host per run.** `ObservationRun` keeps the hosts it has seen; asking again returns the
  stored observation and does not dial. `ObservationRun.handshakes` counts the dials, and a test pins that it
  never exceeds the number of distinct hosts.
- **Raw bytes are retained.** A captured row carries each presented certificate as base64 DER with its SHA-256
  and, when asn1core can frame it, its SPKI SHA-256 (the join key trustatlas uses). A row cannot say `captured`
  without the bytes, and `validate` refuses one that does.
- **Hostile input ends as a recorded limit, never a crash.** A name that is not a DNS reference is `skipped` with
  the reason; more than `MAX_CERTIFICATES` certificates, or one larger than `MAX_CERTIFICATE_BYTES`, ends the row
  as `limit` with the count, because a truncated chain presented as complete is the worse failure.
- **The peer's order is kept.** Position 0 is what the peer sent first (RFC 7671 section 5.2.2 states the
  sender's certificate comes first; a peer that violates it is recorded as it sent it). The chain is read with
  `SSLSocket.get_unverified_chain`, which exists from Python 3.13; `requires-python` here is ">3.12", so on 3.12
  `observe` and `ObservationRun` raise `ObservationError` before dialling rather than record a leaf-only chain.
- **Embedded SCTs** (RFC 6962 section 3.3) of position 0 are listed by log ID, so a join with `ctspy.sct.verify_embedded`
  has what it needs. They are parsed from the certificate's DER structure by `ctspy.certscan`, and a failure
  to parse is recorded as the absence of that field, not as "no SCTs". Only this X.509 channel is observed:
  the ClientHello requests no SCT by TLS extension or OCSP staple (`SCT_CHANNEL_LIMIT`, `sctchannels`), and
  the listed SCTs are not validated here (`sctverify.verify_embedded` does that against pinned keys).

Statuses: `captured`, `refused` (the connection was refused or the address check failed), `timeout`, `no_tls`
(the peer answered but not with TLS), `skipped` (this process chose not to dial: a refused name, a budget),
and `limit` (a limit above ended the row). trustatlas's roadmap names the first five; `limit` is a sixth that
certledger proposes, because folding it into `refused` would hide the difference between a closed port and an
oversize chain. The schema name is `certledger.host-chain/1`; trustatlas refers to it as `host-chain/1` and
that spelling has not been ratified (ROADMAP row `cl.tls-observe`).
"""

from __future__ import annotations

import base64
import datetime
import hashlib
import json
import re
import socket
import ssl
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, cast

from asn1core import Asn1Error, spki_sha256
from ctspy import certscan, sct
from ctspy.errors import CtspyError

from .errors import CertLedgerError, PeerAddressMismatch, Unreachable
from .hostevidence import normalise_host
from .path import Vantage
from .transport import Resolver, Transport

__all__ = [
    "MAX_CERTIFICATES",
    "MAX_CERTIFICATE_BYTES",
    "SCHEMA",
    "SCT_CHANNEL_LIMIT",
    "STATUSES",
    "EndpointObservation",
    "ObservationRun",
    "PresentedCertificate",
    "document",
    "observe",
    "render",
    "validate",
]

SCHEMA = "certledger.host-chain/1"
STATUSES = ("captured", "refused", "timeout", "no_tls", "skipped", "limit")
MAX_CERTIFICATES = 32
MAX_CERTIFICATE_BYTES = 1024 * 1024
DEFAULT_TIMEOUT = 10.0
# `cl.sct-channels` (certledger/sctchannels.py): the ClientHello `ssl` sends carries none of the three extensions
# that request SCTs, so servers MUST NOT send them (RFC 6962 section 3.3.1 paragraph 3, RFC 6066 section 8
# paragraph 16, RFC 9846 section 4.5.1 paragraph 6) and RFC 9162 section 8.1.6 paragraph 2 forbids evaluating
# compliance. tests/test_sct_channels.py parses that ClientHello and keeps this sentence true.
SCT_CHANNEL_LIMIT = (
    "SCTs: only the X.509 certificate-extension channel is observed; the ClientHello requests neither "
    "signed_certificate_timestamp(18), status_request(5) nor transparency_info(52), so a server must not "
    "send SCTs by those channels, their absence says nothing about the host, and no CT compliance is evaluated"
)
LIMITS = (
    "peer-asserted: the chain is what the peer presented, with verification off and no trust store loaded",
    "one handshake per host per run",
    f"at most {MAX_CERTIFICATES} certificates of {MAX_CERTIFICATE_BYTES} octets each are retained; past that the row is `limit`",
    SCT_CHANNEL_LIMIT,
)

Clock = Callable[[], datetime.datetime]


class ObservationError(CertLedgerError):
    """A caller broke the observation contract (not something a peer did)."""


@dataclass(frozen=True, slots=True)
class PresentedCertificate:
    """One certificate as the peer sent it: its position, raw DER, and the digests a join keys on."""

    position: int
    der: bytes
    sha256: str
    spki_sha256: str | None


@dataclass(frozen=True, slots=True)
class EndpointObservation:
    """The result of at most one handshake with one host, including every way it can fail to produce a chain."""

    host: str
    port: int
    status: str
    detail: str | None
    started_utc: str
    duration_ms: int
    path_id: str
    vantage: str
    peer_address: str | None = None
    tls_version: str | None = None
    certificates: tuple[PresentedCertificate, ...] = ()
    chain_length: int | None = None
    embedded_sct_log_ids: tuple[str, ...] | None = None

    def row(self) -> dict[str, Any]:
        """The JSON-able row. Deterministic for a given observation; the clock reading is data, not ambient."""
        out: dict[str, Any] = {
            "host": self.host,
            "port": self.port,
            "status": self.status,
            "peer_asserted": True,
            "tls_verified": False,
            "path_id": self.path_id,
            "vantage": self.vantage,
            "started_utc": self.started_utc,
            "duration_ms": self.duration_ms,
        }
        if self.detail is not None:
            out["detail"] = self.detail
        if self.peer_address is not None:
            out["peer_address"] = self.peer_address
        if self.tls_version is not None:
            out["tls_version"] = self.tls_version
        if self.chain_length is not None:
            out["chain_length"] = self.chain_length
        if self.certificates:
            out["certificates"] = [
                {
                    "position": item.position,
                    "der_b64": base64.b64encode(item.der).decode("ascii"),
                    "sha256": item.sha256,
                    "spki_sha256": item.spki_sha256,
                }
                for item in self.certificates
            ]
        if self.embedded_sct_log_ids is not None:
            out["embedded_sct_log_ids"] = list(self.embedded_sct_log_ids)
        return out


def _utc_now() -> datetime.datetime:
    return datetime.datetime.now(datetime.UTC)


def _stamp(moment: datetime.datetime) -> str:
    return moment.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _spki_or_none(der: bytes) -> str | None:
    """The SPKI SHA-256 of `der`, or None when asn1core cannot frame it (the raw bytes are still retained)."""
    try:
        return spki_sha256(der)
    except Asn1Error:
        return None  # not framed: the join reports the certificate unread


def _present(position: int, der: bytes) -> PresentedCertificate:
    return PresentedCertificate(position, der, hashlib.sha256(der).hexdigest(), _spki_or_none(der))


def _embedded_scts(leaf: bytes) -> tuple[str, ...] | None:
    """Log IDs of the SCTs embedded in the leaf (RFC 6962 section 3.3), or None when they could not be read."""
    try:
        payload = certscan.embedded_sct_list(leaf)
        if payload is None:
            return ()
        return tuple(item.log_id.hex() for item in sct.parse_list(payload))
    except (CtspyError, ValueError):
        return None


def _require_chain_capture() -> None:
    """Refuse to observe on an interpreter that cannot read the whole presented chain.

    `SSLSocket.get_unverified_chain` exists from Python 3.13 and `requires-python` admits 3.12. The only other
    reader, `getpeercert(binary_form=True)`, returns the leaf alone, and a one-certificate row would present a
    truncated chain as what the peer sent, which is the failure this module is built to avoid. So the missing
    method is the caller's environment problem, reported as `ObservationError` before anything is dialled.
    """
    if not hasattr(ssl.SSLSocket, "get_unverified_chain"):
        raise ObservationError(
            "this interpreter's ssl.SSLSocket has no get_unverified_chain (Python 3.13 or newer), "
            "so the presented chain cannot be captured whole; observation is refused, not truncated to the leaf"
        )


def _unverified_context() -> ssl.SSLContext:
    """A client context that verifies nothing and trusts nothing: the point of the capture is what is presented.

    `PROTOCOL_TLS_CLIENT` starts with checking on, so both flags are turned off in the order the interpreter
    requires (`check_hostname` first). No `load_default_certs`, no `set_default_verify_paths`, no environment:
    there is no trust store here to be altered (trust model I1), only an absence of one.
    """
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


def observe(
    host: str,
    *,
    port: int = 443,
    resolver: Resolver,
    transport: Transport,
    vantage: Vantage,
    path_id: str = "tls-observe",
    timeout: float = DEFAULT_TIMEOUT,
    clock: Clock = _utc_now,
) -> EndpointObservation:
    """One handshake with `host`, recorded whatever happens. Never raises for anything a peer or a network did.

    `resolver` and `transport` are the package's own injected seams (I1): the name is resolved by this call and
    the socket is dialled to the address it returned and asserted to have reached it. The TLS name sent is the
    host, so a server that selects its certificate by SNI answers as it would to a client, and an IP literal
    sends no name. A caller bug (a non-positive timeout) raises `ObservationError`.
    """
    if timeout <= 0:
        raise ObservationError("timeout must be positive")
    if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
        raise ObservationError(f"port {port!r} is not an integer 1-65535")
    _require_chain_capture()
    started = clock()
    begun = time.monotonic()
    label = vantage.label()

    def done(status: str, detail: str | None = None, **fields: Any) -> EndpointObservation:
        return EndpointObservation(
            host=host,
            port=port,
            status=status,
            detail=detail,
            started_utc=_stamp(started),
            duration_ms=int((time.monotonic() - begun) * 1000),
            path_id=path_id,
            vantage=label,
            **fields,
        )

    name, refusal = normalise_host(host)
    literal = _is_ip(host)
    if name is None and not literal:
        return done("skipped", f"not queried: {refusal}")
    query = host if literal else str(name)
    try:
        address = resolver(query)
    except Unreachable as failure:
        return done("refused", f"did not resolve: {failure}")
    try:
        sock = transport.connect(address, port, timeout)
    except PeerAddressMismatch as failure:
        return done("refused", f"address assertion failed: {failure}")
    except Unreachable as failure:
        return done(_status_for(failure.__cause__), f"{failure}")
    except OSError as failure:
        return done(_status_for(failure), f"{type(failure).__name__}: {failure}")
    try:
        sock.settimeout(timeout)
        with _unverified_context().wrap_socket(
            sock, server_hostname=None if literal else query
        ) as tls:
            peer = tls.getpeername()
            if peer[0] != address:
                return done(
                    "refused", f"address assertion failed after TLS: {peer[0]} is not {address}"
                )
            # Python 3.13 added the method; typeshed pinned at 3.12 (pyproject) does not know it.
            chain = cast(Any, tls).get_unverified_chain() or []
            if not chain:
                single = tls.getpeercert(binary_form=True)
                chain = [single] if single else []
            version = tls.version()
    except TimeoutError as failure:
        return done("timeout", f"{type(failure).__name__}: {failure}", peer_address=address)
    except ssl.SSLError as failure:
        return done("no_tls", f"{type(failure).__name__}: {failure}", peer_address=address)
    except OSError as failure:
        return done(
            _status_for(failure), f"{type(failure).__name__}: {failure}", peer_address=address
        )
    return _captured(done, [bytes(item) for item in chain], address, version)


def _is_ip(host: str) -> bool:
    for family in (socket.AF_INET, socket.AF_INET6):
        try:
            socket.inet_pton(family, host)
        except (OSError, ValueError):  # ValueError: an embedded NUL, which is no address
            continue
        return True
    return False


def _status_for(failure: BaseException | None) -> str:
    if isinstance(failure, TimeoutError):
        return "timeout"
    return "refused"


def _captured(
    done: Callable[..., EndpointObservation], chain: list[bytes], address: str, version: str | None
) -> EndpointObservation:
    if not chain:
        return done(
            "no_tls",
            "the handshake completed and the peer presented no certificate",
            peer_address=address,
        )
    if len(chain) > MAX_CERTIFICATES:
        return done(
            "limit",
            f"the peer presented {len(chain)} certificates; at most {MAX_CERTIFICATES} are retained",
            peer_address=address,
            tls_version=version,
            chain_length=len(chain),
        )
    biggest = max(len(item) for item in chain)
    if biggest > MAX_CERTIFICATE_BYTES:
        return done(
            "limit",
            f"a presented certificate is {biggest} octets; at most {MAX_CERTIFICATE_BYTES} are retained",
            peer_address=address,
            tls_version=version,
            chain_length=len(chain),
        )
    return done(
        "captured",
        None,
        peer_address=address,
        tls_version=version,
        certificates=tuple(_present(index, der) for index, der in enumerate(chain)),
        chain_length=len(chain),
        embedded_sct_log_ids=_embedded_scts(chain[0]),
    )


@dataclass
class ObservationRun:
    """The state of one run: which hosts were dialled, so no host is dialled twice.

    The portfolio's scanning allowance is one TLS handshake per host per run. Making the run an object, not a
    convention, is what lets a test pin it: `observe` here consults `seen` before it dials, and `handshakes`
    only counts real dials.
    """

    resolver: Resolver
    transport: Transport
    vantage: Vantage
    path_id: str = "tls-observe"
    timeout: float = DEFAULT_TIMEOUT
    clock: Clock = _utc_now
    seen: dict[tuple[str, int], EndpointObservation] = field(default_factory=dict)
    handshakes: int = 0

    def __post_init__(self) -> None:
        _require_chain_capture()

    def observe(self, host: str, port: int = 443) -> EndpointObservation:
        key = (host.strip().lower().removesuffix("."), port)
        found = self.seen.get(key)
        if found is not None:
            return found
        self.handshakes += 1
        result = observe(
            host,
            port=port,
            resolver=self.resolver,
            transport=self.transport,
            vantage=self.vantage,
            path_id=self.path_id,
            timeout=self.timeout,
            clock=self.clock,
        )
        self.seen[key] = result
        return result

    def observe_all(self, hosts: Iterable[str], port: int = 443) -> tuple[EndpointObservation, ...]:
        return tuple(self.observe(host, port) for host in hosts)


def document(observations: Iterable[EndpointObservation]) -> dict[str, Any]:
    """The `certledger.host-chain/1` artifact: rows sorted by (host, port), the limits stated, nothing implied."""
    rows = sorted((item.row() for item in observations), key=lambda row: (row["host"], row["port"]))
    return {"schema": SCHEMA, "limits": list(LIMITS), "rows": rows}


def render(doc: Mapping[str, Any]) -> str:
    """Byte-stable text: sorted keys, two-space indent, one trailing newline."""
    return json.dumps(doc, indent=2, sort_keys=True, ensure_ascii=True) + "\n"


def validate(doc: Any) -> list[str]:
    """Every way `doc` is not a well-formed `certledger.host-chain/1`; an empty list means it is.

    This is the check a consumer runs before it believes a row, and the one that refuses a `captured` row
    without raw bytes: a join over a digest it cannot recompute is a join over a claim. So every digest a row
    states is recomputed from the retained bytes, the SPKI digest included, because that is the key trustatlas
    joins on. The document is treated as hostile input: no shape of it raises, and an unknown key is refused
    rather than ignored, so a field such as `trusted` cannot ride along unread. `docs/host-chain-1.md` is the
    schema in prose; `tests/test_tls_observe.py` pins each refusal.
    """
    if not isinstance(doc, Mapping):
        return [f"document is {type(doc).__name__}, not an object"]
    if doc.get("schema") != SCHEMA:
        return [f"schema is {doc.get('schema')!r}, not {SCHEMA!r}"]
    problems = [
        f"unknown document key {key!r}" for key in sorted(map(str, doc)) if key not in _DOC_KEYS
    ]
    limits = doc.get("limits")
    if (
        not isinstance(limits, list)
        or not limits
        or not all(isinstance(item, str) for item in limits)
    ):
        problems.append("limits is not a non-empty list of strings")
    rows = doc.get("rows")
    if not isinstance(rows, list):
        return [*problems, "rows is not a list"]
    seen: dict[tuple[str, int], int] = {}
    for index, row in enumerate(rows):
        if not isinstance(row, dict):
            problems.append(f"row {index} (?): not an object")
            continue
        where = f"row {index} ({row.get('host')!r})"
        problems.extend(_check_row(where, row))
        host, port = row.get("host"), row.get("port")
        if isinstance(host, str) and _is_port(port):
            key = (host.strip().lower().removesuffix("."), cast(int, port))
            if key in seen:
                problems.append(
                    f"{where}: second row for {key} (row {seen[key]}): one handshake per host per run"
                )
            else:
                seen[key] = index
    return problems


_DOC_KEYS = frozenset({"schema", "limits", "rows"})
_ROW_KEYS = frozenset(
    {
        "host",
        "port",
        "status",
        "peer_asserted",
        "tls_verified",
        "path_id",
        "vantage",
        "started_utc",
        "duration_ms",
        "detail",
        "peer_address",
        "tls_version",
        "chain_length",
        "certificates",
        "embedded_sct_log_ids",
    }
)
_CERTIFICATE_KEYS = frozenset({"position", "der_b64", "sha256", "spki_sha256"})
_HEX64 = re.compile(r"[0-9a-f]{64}")
_STAMP = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
# The base64 length of MAX_CERTIFICATE_BYTES octets; a longer string is refused before it is decoded.
_MAX_B64 = 4 * ((MAX_CERTIFICATE_BYTES + 2) // 3)


def _is_port(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _is_text(value: object) -> bool:
    return isinstance(value, str) and value != ""


def _parses(stamp: str) -> bool:
    try:
        datetime.datetime.strptime(stamp, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def _check_row(where: str, row: dict[str, Any]) -> list[str]:
    problems = [
        f"{where}: unknown key {key!r}" for key in sorted(map(str, row)) if key not in _ROW_KEYS
    ]
    status = row.get("status")
    if not isinstance(status, str) or status not in STATUSES:
        problems.append(f"{where}: status {status!r} is not one of {STATUSES}")
        status = None
    if row.get("peer_asserted") is not True or row.get("tls_verified") is not False:
        problems.append(f"{where}: must say peer_asserted true and tls_verified false")
    host = row.get("host")
    if not isinstance(host, str) or (host == "" and status != "skipped"):
        problems.append(f"{where}: host is not a string (it may be empty only on a skipped row)")
    if not _is_port(row.get("port")):
        problems.append(f"{where}: port {row.get('port')!r} is not an integer 1-65535")
    # The receipt (invariant 6): an observation without its path, vantage and time is not publishable data.
    for name in ("path_id", "vantage"):
        if not _is_text(row.get(name)):
            problems.append(f"{where}: receipt field {name} is missing or empty")
    started = row.get("started_utc")
    if not isinstance(started, str) or not _STAMP.fullmatch(started) or not _parses(started):
        problems.append(
            f"{where}: receipt field started_utc {started!r} is not YYYY-MM-DDTHH:MM:SSZ"
        )
    duration = row.get("duration_ms")
    if not isinstance(duration, int) or isinstance(duration, bool) or duration < 0:
        problems.append(
            f"{where}: receipt field duration_ms {duration!r} is not a non-negative integer"
        )
    for name in ("detail", "peer_address", "tls_version"):
        if name in row and not _is_text(row[name]):
            problems.append(f"{where}: {name} is present but not a non-empty string")
    length = row.get("chain_length")
    if "chain_length" in row and (
        not isinstance(length, int) or isinstance(length, bool) or length < 1
    ):
        problems.append(f"{where}: chain_length {length!r} is not a positive integer")
    if status is not None:
        problems.extend(_check_status(where, status, row))
    return problems


def _check_status(where: str, status: str, row: dict[str, Any]) -> list[str]:
    """What each status must and must not carry: the fields that make it mean what it says."""
    problems: list[str] = []
    if status != "captured":
        if "certificates" in row:
            problems.append(f"{where}: carries certificates but is not captured")
        if "embedded_sct_log_ids" in row:
            problems.append(f"{where}: carries embedded_sct_log_ids but is not captured")
        if not _is_text(row.get("detail")):
            problems.append(f"{where}: a {status} row must say why in detail")
        if status == "limit" and "chain_length" not in row:
            problems.append(
                f"{where}: a limit row must carry the chain_length it refused to retain"
            )
        if status != "limit" and "chain_length" in row:
            problems.append(f"{where}: a {status} row has no chain to count")
        if status == "skipped" and "peer_address" in row:
            problems.append(f"{where}: a skipped row was never dialled and has no peer_address")
        return problems
    certificates = row.get("certificates")
    if not certificates:
        return [f"{where}: captured without retained certificates"]
    if not isinstance(certificates, list):
        return [f"{where}: certificates is not a list"]
    if len(certificates) > MAX_CERTIFICATES:
        problems.append(
            f"{where}: {len(certificates)} certificates retained; at most {MAX_CERTIFICATES}"
        )
    if row.get("chain_length") != len(certificates):
        problems.append(
            f"{where}: chain_length {row.get('chain_length')!r} is not the {len(certificates)} retained"
        )
    for name in ("peer_address", "tls_version"):
        if name not in row:
            problems.append(f"{where}: a captured row must carry {name}")
    scts = row.get("embedded_sct_log_ids")
    if scts is not None and (
        not isinstance(scts, list)
        or not all(isinstance(item, str) and _HEX64.fullmatch(item) for item in scts)
    ):
        problems.append(
            f"{where}: embedded_sct_log_ids is not a list of 64-digit lowercase hex log IDs"
        )
    problems.extend(_check_certificates(where, certificates))
    return problems


def _check_certificates(where: str, certificates: list[Any]) -> list[str]:
    problems: list[str] = []
    for expected, item in enumerate(certificates[:MAX_CERTIFICATES]):
        position = item.get("position") if isinstance(item, dict) else None
        if not isinstance(position, int) or isinstance(position, bool) or position != expected:
            problems.append(f"{where}: certificate {expected} is out of order or malformed")
            continue
        unknown = sorted(str(key) for key in item if key not in _CERTIFICATE_KEYS)
        if unknown:
            problems.append(f"{where}: certificate {expected} has unknown keys {unknown}")
        encoded = item.get("der_b64")
        if not isinstance(encoded, str) or len(encoded) > _MAX_B64:
            problems.append(
                f"{where}: certificate {expected} der_b64 is not a string within the size limit"
            )
            continue
        try:
            raw = base64.b64decode(encoded, validate=True)
        except ValueError:
            problems.append(f"{where}: certificate {expected} is not base64")
            continue
        if not raw:
            problems.append(f"{where}: certificate {expected} has no raw bytes")
            continue
        if hashlib.sha256(raw).hexdigest() != item.get("sha256"):
            problems.append(f"{where}: certificate {expected} sha256 does not match its bytes")
        if _spki_or_none(raw) != item.get("spki_sha256"):
            problems.append(
                f"{where}: certificate {expected} spki_sha256 {item.get('spki_sha256')!r} "
                "is not what its bytes give"
            )
    return problems
