"""`cl.sct-channels`: which of the SCT delivery channels an observation could have seen, and which it asked for.

A server can deliver SCTs three ways (RFC 6962 section 3.3 paragraph 1): embedded in the certificate (X.509
extension 1.3.6.1.4.1.11129.2.4.2), in the `signed_certificate_timestamp` TLS extension (18, RFC 6962 section 6
paragraph 1), or in a stapled OCSP response (`status_request`, 5, RFC 6066 section 8). RFC 9162 replaces the TLS
extension with `transparency_info` (52, RFC 9162 section 6.5 and table 7). Clients "MUST implement all three"
(RFC 6962 section 3.3 paragraph 10; RFC 9162 section 8.1.1 paragraph 1).

Only the X.509 channel needs nothing from the client. The other three are sent only if the ClientHello asked:
"Servers MUST only send SCTs to clients who have indicated support for the extension in the ClientHello" (RFC
6962 section 3.3.1 paragraph 3); a server "MUST NOT send the CertificateStatus message unless it received a
status_request extension" (RFC 6066 section 8 paragraph 16); in TLS 1.3, extensions in the server's Certificate
message "MUST correspond to ones from the ClientHello message" (RFC 9846 section 4.5.1 paragraph 6). So a
channel that was not requested is `not_requested`, and its silence says **nothing** about the host - it is the
client's limit, not a finding.

Python's `ssl` module (measured on 3.14 with OpenSSL 3.0) sends none of 5, 18 or 52 and has no API to add them,
so `endpoint` observes the X.509 channel only, and its `LIMITS` say so. RFC 9162 section 8.1.6 paragraph 2 then
forbids the conclusion a reader would most like to draw: a client "MUST NOT evaluate compliance if it did not
include both the transparency_info and status_request TLS extensions in the ClientHello".
`SctChannels.may_evaluate_compliance` is derived from the ClientHello actually sent, never set by a caller, and
it also requires `signed_certificate_timestamp`, because every deployed log issues v1 SCTs and a v1 TLS-extension
SCT arrives only when 18 was requested (RFC 6962 section 3.3.1 paragraph 3). It is stricter than RFC 9162 alone,
never looser.

`client_hello` produces the ClientHello an `ssl.SSLContext` would send by running the handshake into a memory
BIO; no socket is opened, so reading what the observer asks for is offline by construction.
"""

from __future__ import annotations

import contextlib
import ssl
from collections.abc import Iterable
from dataclasses import dataclass

from .endpoint import _unverified_context
from .errors import CertLedgerError

__all__ = [
    "CHANNELS",
    "NOT_REQUESTED",
    "OBSERVED",
    "SIGNED_CERTIFICATE_TIMESTAMP",
    "STATUS_REQUEST",
    "TRANSPARENCY_INFO",
    "UNOBSERVED",
    "ClientHelloError",
    "SctChannels",
    "client_hello",
    "client_hello_extensions",
    "endpoint_channels",
    "for_client_hello",
]

STATUS_REQUEST = 5  # RFC 6066 section 1.1 paragraph 3
SIGNED_CERTIFICATE_TIMESTAMP = 18  # RFC 6962 section 6 paragraph 1
TRANSPARENCY_INFO = 52  # RFC 9162 table 7

OBSERVED = "observed"
NOT_REQUESTED = "not_requested"
UNOBSERVED = "unobserved"

X509_EXTENSION = "x509_extension"
TLS_EXTENSION = "tls_extension"
OCSP_STAPLE = "ocsp_staple"
TRANSPARENCY_INFO_CHANNEL = "transparency_info"
CHANNELS = (X509_EXTENSION, TLS_EXTENSION, OCSP_STAPLE, TRANSPARENCY_INFO_CHANNEL)
_REQUEST = {
    TLS_EXTENSION: SIGNED_CERTIFICATE_TIMESTAMP,
    OCSP_STAPLE: STATUS_REQUEST,
    TRANSPARENCY_INFO_CHANNEL: TRANSPARENCY_INFO,
}


class ClientHelloError(CertLedgerError):
    """The bytes are not a TLS record carrying a ClientHello this reader can walk."""


@dataclass(frozen=True, slots=True)
class SctChannels:
    """Each SCT channel as `observed`, `not_requested` or `unobserved`, and what the ClientHello asked for.

    `unobserved` means the channel was available (requested, or the X.509 extension) but this process did not
    read what came back - for the X.509 channel, an extension that could not be parsed. It is never "absent".
    """

    x509_extension: str
    tls_extension: str
    ocsp_staple: str
    transparency_info: str
    requested: frozenset[int]

    @property
    def may_evaluate_compliance(self) -> bool:
        """RFC 9162 section 8.1.6 paragraph 2 (plus 18 for v1 SCTs): only if every TLS channel was requested."""
        return {STATUS_REQUEST, TRANSPARENCY_INFO, SIGNED_CERTIFICATE_TIMESTAMP} <= self.requested

    def as_dict(self) -> dict[str, str]:
        return {name: getattr(self, name) for name in CHANNELS}


def for_client_hello(
    requested: Iterable[int], *, x509_read: bool, observed: Iterable[str] = ()
) -> SctChannels:
    """The channel states for an observation whose ClientHello carried `requested` extension types.

    `x509_read` says whether position 0's SCT extension was read (present-and-empty or absent both count as
    read); `observed` names the TLS-level channels whose response this process actually read.
    """
    asked = frozenset(requested)
    seen = frozenset(observed)
    unknown = seen - set(_REQUEST)
    if unknown:
        raise ValueError(f"unknown TLS-level channels {sorted(unknown)}")
    states: dict[str, str] = {X509_EXTENSION: OBSERVED if x509_read else UNOBSERVED}
    for channel, extension in _REQUEST.items():
        if extension not in asked:
            if channel in seen:
                raise ValueError(f"{channel} cannot be observed when it was not requested")
            states[channel] = NOT_REQUESTED
        else:
            states[channel] = OBSERVED if channel in seen else UNOBSERVED
    return SctChannels(requested=asked, **states)


def client_hello(context: ssl.SSLContext, server_hostname: str | None = None) -> bytes:
    """The first flight `context` sends, captured from a memory BIO. Opens no socket."""
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = context.wrap_bio(incoming, outgoing, server_hostname=server_hostname)
    # SSLWantReadError: it has written the ClientHello and waits for a server that is not there.
    with contextlib.suppress(ssl.SSLWantReadError):
        tls.do_handshake()
    return outgoing.read()


class _Cursor:
    def __init__(self, data: bytes) -> None:
        self.data, self.at = data, 0

    def take(self, count: int) -> bytes:
        if self.at + count > len(self.data):
            raise ClientHelloError(f"truncated: wanted {count} octets at {self.at}")
        out = self.data[self.at : self.at + count]
        self.at += count
        return out

    def number(self, width: int) -> int:
        return int.from_bytes(self.take(width), "big")

    def vector(self, width: int) -> bytes:
        return self.take(self.number(width))


def client_hello_extensions(flight: bytes) -> tuple[int, ...]:
    """The extension types of the ClientHello in `flight`, in the order sent (RFC 9846 section 4.2.2).

    `flight` is TLS records; the handshake fragments of every handshake record are joined first, so a
    ClientHello split across records is read whole.
    """
    records = _Cursor(flight)
    handshake = b""
    while records.at < len(flight):
        content_type = records.number(1)
        records.take(2)  # legacy_record_version
        fragment = records.vector(2)
        if content_type != 22:
            raise ClientHelloError(f"record content type {content_type} is not handshake(22)")
        handshake += fragment
    message = _Cursor(handshake)
    if message.number(1) != 1:
        raise ClientHelloError("the first handshake message is not client_hello(1)")
    body = _Cursor(message.vector(3))
    body.take(2 + 32)  # legacy_version, random
    body.vector(1)  # legacy_session_id
    body.vector(2)  # cipher_suites
    body.vector(1)  # legacy_compression_methods
    extensions = _Cursor(body.vector(2))
    if body.at != len(body.data):
        raise ClientHelloError("octets follow the extensions block")
    types: list[int] = []
    while extensions.at < len(extensions.data):
        types.append(extensions.number(2))
        extensions.vector(2)
    return tuple(types)


def endpoint_channels(*, x509_read: bool) -> SctChannels:
    """The channel states for an `endpoint.observe` row, from the ClientHello its own context sends."""
    extensions = client_hello_extensions(client_hello(_unverified_context(), "example.test"))
    return for_client_hello(extensions, x509_read=x509_read)
