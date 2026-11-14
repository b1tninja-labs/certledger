"""`cl.ocsp-sct`: SCTs delivered in a stapled OCSP response, credited only to the certificate the response names.

The third SCT channel (RFC 6962 section 3.3 paragraph 1): an OCSP response whose extension
1.3.6.1.4.1.11129.2.4.5 carries a `SignedCertificateTimestampList` inside an OCTET STRING (paragraphs 2 and 5-7).
An OCSP response can describe several certificates, one `SingleResponse` each (RFC 6960 section 4.2.1 paragraphs
12 and 15), and RFC 9162 section 7.1.1 paragraph 1 says the SCTs in a SingleResponse's `singleExtensions` "MUST
be for the certificate identified by the certID of that SingleResponse". So the SCTs are read **per
SingleResponse**, and only those whose `certID` names the certificate in hand are judged. SCTs under a certID for
another certificate are refused and counted, never verified and never credited; SCTs in `responseExtensions`
are bound to no certID and are counted as unbound for the same reason.

`certID` matching follows RFC 6960 section 4.1.1 paragraphs 19-22: `issuerNameHash` over the DER of the issuer
field of the certificate being checked, `issuerKeyHash` over the issuer's subjectPublicKey BIT STRING value
without its tag, length and unused-bits octet (erratum 6167 states that last part), and the serial number. A hash
algorithm this module does not know leaves the SingleResponse `undecided`: its SCTs are neither credited nor
refused. Before any matching, the issuer the caller supplied must have signed the certificate
(`pkix.validity.check_signature_with_spki`), so a caller's wrong issuer cannot turn into "another certificate".

Verification is `sctverify.judge` over the `x509_entry` (RFC 6962 section 3.2 paragraphs 10 and 15: the signed
entry is the certificate itself), and then over the `precert_entry` rebuilt from the certificate, which RFC 9162
section 7.1.1 paragraph 1 also allows ("or for a precertificate that corresponds to that certificate"); RFC 6962
section 3.2 paragraph 14 leaves the entry type implicit from context. The OCSP response's own signature is not
checked here: the SCTs are authenticated by the log's signature over the pinned key (trust model I2) and bound to
the certificate by the signed entry, and neither depends on who signed the OCSP response. Parsing is asn1core's,
strict DER (RFC 6960 section 4.2.1 paragraph 9: the response is the DER encoding of BasicOCSPResponse), over the
stored bytes. Nothing a response contains raises: a malformed one is the `unreadable` status with the reason.
"""

from __future__ import annotations

import contextlib
import hashlib
from dataclasses import dataclass

from asn1core import Asn1Error, Node, decode, decode_oid, parse_certificate
from ctspy import sct as ctsct
from ctspy.entry import TimestampedEntry
from ctspy.errors import CtspyError

from .keys import KeyRing
from .sctverify import SctVerdict, choose_issuer, judge, precert_entry, x509_entry

__all__ = [
    "OCSP_SCT_OID",
    "OcspSctReport",
    "SingleResponseScts",
    "read_stapled_scts",
]

OCSP_SCT_OID = (1, 3, 6, 1, 4, 1, 11129, 2, 4, 5)  # RFC 6962 section 3.3 paragraph 1
_ID_PKIX_OCSP_BASIC = (1, 3, 6, 1, 5, 5, 7, 48, 1, 1)  # RFC 6960 section 4.2.1 paragraph 7
_HASHES = {
    (1, 3, 14, 3, 2, 26): "sha1",
    (2, 16, 840, 1, 101, 3, 4, 2, 1): "sha256",
    (2, 16, 840, 1, 101, 3, 4, 2, 2): "sha384",
    (2, 16, 840, 1, 101, 3, 4, 2, 3): "sha512",
}
_SEQUENCE, _OCTET_STRING, _OID, _INTEGER, _ENUMERATED, _BIT_STRING, _BOOLEAN = 16, 4, 6, 2, 10, 3, 1

MATCH = "match"
OTHER = "other"
UNDECIDED = "undecided"


class _Malformed(Exception):
    """Internal: the response does not have the shape RFC 6960 section 4.2.1 gives it."""


@dataclass(frozen=True, slots=True)
class SingleResponseScts:
    """One SingleResponse: whether its certID names the certificate, and its SCTs judged only if it does."""

    index: int
    cert_id: str
    reason: str
    sct_count: int | None
    """SCTs in its singleExtensions; None when the extension is present but cannot be read."""
    scts: tuple[SctVerdict, ...] = ()


@dataclass(frozen=True, slots=True)
class OcspSctReport:
    """Every SingleResponse of one stapled response, and what it says about one certificate's SCTs.

    `status`: `read`, `unreadable` (not a well-formed OCSP response), `not_successful` (responseStatus other
    than successful(0), which carries no responseBytes, RFC 6960 section 4.2.1 paragraph 1), `not_basic` (a
    responseType this module does not read), or `issuer_unconfirmed` (the issuer given did not sign the
    certificate, so no certID can be matched).
    """

    status: str
    detail: str | None
    responses: tuple[SingleResponseScts, ...] = ()
    unbound_sct_count: int = 0

    @property
    def scts(self) -> tuple[SctVerdict, ...]:
        """The judged SCTs of the SingleResponses whose certID names the certificate."""
        return tuple(item for response in self.responses for item in response.scts)

    @property
    def refused_sct_count(self) -> int:
        """SCTs refused because their SingleResponse names another certificate (RFC 9162 section 7.1.1)."""
        return sum(r.sct_count or 0 for r in self.responses if r.cert_id == OTHER)


def _node(data: bytes) -> Node:
    node, end = decode(data, der=True)
    if end != len(data):
        raise _Malformed(f"{len(data) - end} octets follow the DER object")
    return node


def _universal(node: Node, number: int, what: str) -> Node:
    if node.tag.tag_class != 0 or node.tag.number != number:
        raise _Malformed(f"{what} has tag {node.tag}, not universal {number}")
    return node


def _payload(node: Node, number: int, what: str) -> bytes:
    return bytes(_universal(node, number, what).content())


def _context(node: Node, number: int) -> bool:
    return node.tag.is_context(number)


def _extensions(wrapper: Node) -> list[tuple[tuple[int, ...], bytes]]:
    """`[n] EXPLICIT Extensions`: (extnID, extnValue octets) pairs, RFC 5280 section 4.1."""
    if len(wrapper.children) != 1:
        raise _Malformed("an EXPLICIT Extensions wrapper must hold exactly one SEQUENCE")
    out: list[tuple[tuple[int, ...], bytes]] = []
    for extension in _universal(wrapper.children[0], _SEQUENCE, "Extensions").children:
        parts = _universal(extension, _SEQUENCE, "Extension").children
        if len(parts) not in (2, 3):
            raise _Malformed("an Extension is not extnID, critical?, extnValue")
        oid = decode_oid(_payload(parts[0], _OID, "extnID"))
        if len(parts) == 3:
            _universal(parts[1], _BOOLEAN, "critical")
        out.append((oid, _payload(parts[-1], _OCTET_STRING, "extnValue")))
    return out


def _sct_list(value: bytes) -> tuple[ctsct.SignedCertificateTimestamp, ...]:
    """extnValue holds `SignedCertificateTimestampList ::= OCTET STRING` (RFC 6962 section 3.3 paragraph 2)."""
    return ctsct.parse_list(_payload(_node(value), _OCTET_STRING, "SignedCertificateTimestampList"))


def _responses(response: bytes) -> tuple[str, str | None, list[Node], list[Node]]:
    """(status, detail, SingleResponse nodes, responseExtensions wrappers) of an OCSPResponse."""
    top = _universal(_node(response), _SEQUENCE, "OCSPResponse").children
    if not top:
        raise _Malformed("OCSPResponse is empty")
    status = int.from_bytes(_payload(top[0], _ENUMERATED, "responseStatus"), "big", signed=True)
    if status != 0:
        return "not_successful", f"responseStatus is {status}, not successful(0)", [], []
    if len(top) != 2 or not _context(top[1], 0) or len(top[1].children) != 1:
        raise _Malformed("a successful OCSPResponse must carry [0] EXPLICIT ResponseBytes")
    response_bytes = _universal(top[1].children[0], _SEQUENCE, "ResponseBytes").children
    if len(response_bytes) != 2:
        raise _Malformed("ResponseBytes is not responseType, response")
    kind = decode_oid(_payload(response_bytes[0], _OID, "responseType"))
    if kind != _ID_PKIX_OCSP_BASIC:
        return (
            "not_basic",
            f"responseType {'.'.join(map(str, kind))} is not id-pkix-ocsp-basic",
            [],
            [],
        )
    basic = _node(_payload(response_bytes[1], _OCTET_STRING, "response"))
    basic_parts = _universal(basic, _SEQUENCE, "BasicOCSPResponse").children
    if len(basic_parts) not in (3, 4):
        raise _Malformed("BasicOCSPResponse has the wrong number of fields")
    data = list(_universal(basic_parts[0], _SEQUENCE, "ResponseData").children)
    if data and _context(data[0], 0):
        data.pop(0)  # version [0] EXPLICIT
    if len(data) < 3 or not (_context(data[0], 1) or _context(data[0], 2)):
        raise _Malformed("ResponseData lacks responderID, producedAt and responses")
    singles = list(_universal(data[2], _SEQUENCE, "responses").children)
    rest = data[3:]
    wrappers = [node for node in rest if _context(node, 1)]
    if len(rest) != len(wrappers) or len(wrappers) > 1:
        raise _Malformed("ResponseData has unexpected fields after responses")
    return "read", None, singles, wrappers


def _issuer_key_bits(issuer_spki: bytes) -> bytes:
    """The subjectPublicKey BIT STRING value without the unused-bits octet (RFC 6960 4.1.1 paragraph 21)."""
    parts = _universal(_node(issuer_spki), _SEQUENCE, "SubjectPublicKeyInfo").children
    if len(parts) != 2:
        raise _Malformed("SubjectPublicKeyInfo is not algorithm, subjectPublicKey")
    bits = _payload(parts[1], _BIT_STRING, "subjectPublicKey")
    if not bits or bits[0] != 0:
        raise _Malformed("subjectPublicKey declares unused bits")
    return bits[1:]


def _match(cert_id: Node, issuer_name: bytes, key_bits: bytes, serial: int) -> tuple[str, str]:
    parts = _universal(cert_id, _SEQUENCE, "CertID").children
    if len(parts) != 4:
        raise _Malformed("CertID is not hashAlgorithm, issuerNameHash, issuerKeyHash, serialNumber")
    algorithm = _universal(parts[0], _SEQUENCE, "hashAlgorithm").children
    if not algorithm:
        raise _Malformed("hashAlgorithm is empty")
    oid = decode_oid(_payload(algorithm[0], _OID, "hashAlgorithm.algorithm"))
    name_hash = _payload(parts[1], _OCTET_STRING, "issuerNameHash")
    key_hash = _payload(parts[2], _OCTET_STRING, "issuerKeyHash")
    their_serial = int.from_bytes(_payload(parts[3], _INTEGER, "serialNumber"), "big", signed=True)
    if their_serial != serial:
        return OTHER, f"the certID names serial {their_serial}, not {serial}"
    name = _HASHES.get(oid)
    if name is None:
        return (
            UNDECIDED,
            f"the certID hash {'.'.join(map(str, oid))} is not one this module computes",
        )
    if hashlib.new(name, issuer_name).digest() != name_hash:
        return OTHER, "the certID's issuerNameHash is not the hash of this certificate's issuer"
    if hashlib.new(name, key_bits).digest() != key_hash:
        return OTHER, "the certID's issuerKeyHash is not the hash of this issuer's key"
    return MATCH, f"the certID ({name}) names this certificate"


def read_stapled_scts(
    response: bytes, certificate: bytes, issuer: bytes, ring: KeyRing
) -> OcspSctReport:
    """Read the SCTs a stapled OCSP `response` carries for `certificate`, issued by `issuer`, and judge them."""
    confirmed = choose_issuer([certificate, issuer])
    if confirmed.spki is None:
        return OcspSctReport("issuer_unconfirmed", confirmed.reason)
    try:
        parsed = parse_certificate(certificate)
        key_bits = _issuer_key_bits(confirmed.spki)
        status, detail, singles, wrappers = _responses(response)
    except (_Malformed, Asn1Error, ValueError) as exc:
        return OcspSctReport("unreadable", f"{type(exc).__name__}: {exc}")
    if status != "read":
        return OcspSctReport(status, detail)
    issuer_spki = confirmed.spki
    try:
        unbound = sum(
            len(_sct_list(value))
            for wrapper in wrappers
            for oid, value in _extensions(wrapper)
            if oid == OCSP_SCT_OID
        )
        results = [
            _single(
                index,
                node,
                certificate,
                issuer_spki,
                parsed.issuer.raw,
                key_bits,
                parsed.serial,
                ring,
            )
            for index, node in enumerate(singles)
        ]
    except (_Malformed, Asn1Error, CtspyError, ValueError) as exc:
        return OcspSctReport("unreadable", f"{type(exc).__name__}: {exc}")
    return OcspSctReport("read", None, tuple(results), unbound)


def _single(
    index: int,
    node: Node,
    certificate: bytes,
    issuer_spki: bytes,
    issuer_name: bytes,
    key_bits: bytes,
    serial: int,
    ring: KeyRing,
) -> SingleResponseScts:
    parts = _universal(node, _SEQUENCE, "SingleResponse").children
    if len(parts) < 3:
        raise _Malformed("SingleResponse lacks certID, certStatus, thisUpdate")
    wrappers = [part for part in parts[3:] if _context(part, 1)]
    values = [
        value for wrapper in wrappers for oid, value in _extensions(wrapper) if oid == OCSP_SCT_OID
    ]
    verdict, reason = _match(parts[0], issuer_name, key_bits, serial)
    try:
        scts = tuple(item for value in values for item in _sct_list(value))
    except (_Malformed, Asn1Error, CtspyError, ValueError) as exc:
        return SingleResponseScts(
            index, verdict, f"{reason}; the SCT list cannot be read: {exc}", None
        )
    if verdict != MATCH:
        return SingleResponseScts(index, verdict, reason, len(scts))
    judged = tuple(judge(item, _entries(item, certificate, issuer_spki), ring) for item in scts)
    return SingleResponseScts(index, verdict, reason, len(scts), judged)


def _entries(
    item: ctsct.SignedCertificateTimestamp, certificate: bytes, issuer_spki: bytes
) -> list[tuple[str, TimestampedEntry]]:
    entries = [("x509_entry", x509_entry(certificate, item.timestamp, item.extensions))]
    with contextlib.suppress(CtspyError, ValueError):  # the x509_entry reading then stands alone
        entries.append(
            (
                "precert_entry",
                precert_entry(certificate, issuer_spki, item.timestamp, item.extensions),
            )
        )
    return entries
