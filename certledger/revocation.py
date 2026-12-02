"""Where a stored certificate says to ask whether it was revoked.

A Certificate Transparency entry is the certificate the log accepted. It has no
revocation reason. The reason, when one was published, is on a CRL or an OCSP
response. This module reads the CRL distribution URLs out of the certificate
and, only when asked, downloads one CRL and looks for the serial.

The download does not use proxy environment variables or the operating system
trust store. The CRL's signature is not checked here, so a listing is what the
bytes said, not an authenticated statement.
"""

from __future__ import annotations

import ssl
import urllib.error
import urllib.request
from collections.abc import Callable
from typing import Any
from urllib.parse import urlsplit

from asn1core import Certificate, decode, decode_oid, parse_crl
from asn1core.errors import Asn1Error
from asn1core.extensions import parse_crl_distribution_points
from asn1core.tag import TagClass

SCHEMA = "certledger.revocation-check/1"
LIMITS = (
    "stored prefix only",
    "single path",
    "a CRL listing is not a log entry",
    "the CRL signature was not checked",
)
MAX_CRL_BYTES = 2_000_000
_CRL_DP = "2.5.29.31"
_AIA = "1.3.6.1.5.5.7.1.1"
_OCSP = (1, 3, 6, 1, 5, 5, 7, 48, 1)

__all__ = [
    "LIMITS",
    "MAX_CRL_BYTES",
    "SCHEMA",
    "check_certificate",
    "crl_urls",
    "fetch_crl",
    "ocsp_urls",
    "serial_status",
]


def crl_urls(certificate: Certificate) -> list[str]:
    """HTTP and HTTPS distribution-point URLs on this certificate, in order."""
    extension = certificate.extension(_CRL_DP)
    if extension is None:
        return []
    found: list[str] = []
    try:
        points = parse_crl_distribution_points(extension.value)
    except Asn1Error:
        return []
    for point in points:
        names = point.full_name or ()
        for name in names:
            if name.kind != "uniformResourceIdentifier" or not isinstance(name.value, str):
                continue
            if _allowed(name.value) and name.value not in found:
                found.append(name.value)
    return found


def ocsp_urls(certificate: Certificate) -> list[str]:
    """HTTP and HTTPS OCSP responder URLs on this certificate, in order.

    The page lists them. Neither the browser link nor `?fetch=1` posts an
    OCSP request; that request is a POST of a certificate identifier.
    """
    extension = certificate.extension(_AIA)
    if extension is None:
        return []
    try:
        sequence, end = decode(extension.value, der=True)
    except Asn1Error:
        return []
    if end != len(extension.value):
        return []
    found: list[str] = []
    for description in sequence.children:
        parts = list(description.children)
        if len(parts) != 2:
            continue
        method = parts[0]
        if method.tag.tag_class != TagClass.universal or method.tag.number != 6:
            continue
        try:
            oid = decode_oid(method.content())
        except Asn1Error:
            continue
        if oid != _OCSP:
            continue
        place = parts[1]
        if (
            place.tag.tag_class != TagClass.context
            or place.tag.number != 6
            or place.tag.constructed
            or place.payload is None
        ):
            continue
        try:
            url = place.payload.decode("ascii")
        except UnicodeDecodeError:
            continue
        if _allowed(url) and url not in found:
            found.append(url)
    return found


def serial_status(crl_bytes: bytes, serial: int) -> dict[str, Any]:
    """Whether `serial` is listed, and the reason name when it is.

    A CRL that does not list the serial has `listed` false and `reason` null.
    That is not a statement that the certificate is current.
    """
    crl = parse_crl(crl_bytes)
    for entry in crl.revoked:
        if entry.serial == serial:
            return {"listed": True, "reason": entry.reason_name}
    return {"listed": False, "reason": None}


def check_certificate(
    certificate: Certificate | None,
    *,
    fetch: bool,
    opener: Callable[[str], bytes] | None = None,
) -> dict[str, Any]:
    """URLs from the certificate, and a listing only when `fetch` is true.

    `listed` false means this CRL's bytes do not contain the serial. It does
    not mean the certificate is current, and it is not a log statement.
    """
    urls = [] if certificate is None else crl_urls(certificate)
    responders = [] if certificate is None else ocsp_urls(certificate)
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "serial": None if certificate is None else str(certificate.serial),
        "crl_urls": urls,
        "ocsp_urls": responders,
        "fetched": False,
        "listed": None,
        "reason": None,
        "signature_checked": False,
        "note": None,
        "limits": list(LIMITS),
        "may_claim_absent": False,
    }
    if certificate is None:
        document["note"] = "this leaf has no certificate bytes to read a distribution point from"
        return document
    if not fetch:
        return document
    if not urls:
        document["note"] = "this certificate has no HTTP CRL distribution point"
        return document
    try:
        body = fetch_crl(urls[0], opener=opener)
        status = serial_status(body, certificate.serial)
    except (Asn1Error, OSError, ValueError) as exc:
        document["note"] = str(exc)[:200]
        return document
    document["fetched"] = True
    document["listed"] = status["listed"]
    document["reason"] = status["reason"]
    document["crl_url"] = urls[0]
    return document


def fetch_crl(url: str, *, opener: Callable[[str], bytes] | None = None) -> bytes:
    """Download one CRL. Redirects are refused. The URL must be http or https."""
    if not _allowed(url):
        raise ValueError("the CRL URL is not an http or https URL")
    body = opener(url) if opener is not None else _download(url)
    if len(body) > MAX_CRL_BYTES:
        raise ValueError("the CRL is larger than this reader will hold")
    return body


def _allowed(url: str) -> bool:
    parts = urlsplit(url)
    return parts.scheme in {"http", "https"} and bool(parts.netloc) and not parts.username


def _download(url: str) -> bytes:
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    handler = urllib.request.HTTPSHandler(context=context)
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirect(),
        handler,
    )
    request = urllib.request.Request(url, method="GET")
    try:
        with opener.open(request, timeout=8) as response:
            body = response.read(MAX_CRL_BYTES + 1)
    except urllib.error.HTTPError as exc:
        raise ValueError(f"the CRL server returned status {exc.code}") from exc
    if not isinstance(body, bytes):
        raise ValueError("the CRL download was not bytes")
    return body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args: Any, **_kwargs: Any) -> None:
        return None
