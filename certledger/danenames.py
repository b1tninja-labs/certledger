"""`cl.dane-reference-ids`: which names a DANE client checks the server certificate against, and which it sends.

`danepath` checks the leaf certificate's names; this module decides the list it checks against, from the TLSA
owner name the records were found at and the DNSSEC status of the lookups that led there. It reads no DNS and no
certificate. The rules, read through the primarysource `rfc_*` tools on 2026-11-14 (RFC 7671 and RFC 7673 have no
errata on file):

- **The TLSA base domain is the primary name.** RFC7671§10.2¶3: except for DANE-EE(3), "DANE clients MUST verify
  that the client has reached the correct server by checking that the server name is listed in the server
  certificate's SAN or CN (when still supported). The primary server name used for this comparison MUST be the
  TLSA base domain". RFC7671§10.2¶2: the SNI HostName MUST be the base domain of the TLSA RRset. The base domain
  is the owner name `_<port>._<proto>.<base>` without its two prefix labels (RFC 6698 section 3, the form
  `namespy.dane.tlsa_owner_name` builds); `tlsa_base_domain` reads it back and refuses anything else.
- **Secure CNAME expansion.** RFC7671§7¶4: "When the TLSA base domain is the result of "secure" CNAME expansion,
  the resulting domain name MUST be used as the HostName in the client's SNI extension and MUST be the primary
  reference identifier". A base domain other than the host the caller asked for is therefore accepted only with a
  secure expansion status (RFC7671§7¶2: at each stage the status is noted); otherwise `ReferenceIdError`.
- **SRV.** The TLSA base domain is the SRV target (RFC7673§3.3¶1). With a secure SRV RRset (RFC7673§3.1¶3: the
  whole alias chain secure), RFC7673§4.1¶3 has the reference identifiers "include both the service domain name and
  the SRV target server hostname"; with an insecure one, RFC7673§4.1¶2 says they "MUST NOT include the SRV target
  server hostname". An insecure SRV also means DANE does not apply at all (RFC7673§3.1¶4), so the target is never a
  reference identifier and the TLSA records found under it are not used: `srv_reference_ids` then returns the
  service domain alone and `dane_applies=False`. The SNI follows RFC7671§10.2¶2 (the TLSA base domain) when DANE
  applies and RFC7673§4.1¶2 (the service domain) when it does not.
- **DANE-EE(3) skips name checks**: RFC7673§4.2¶2 ("the client MUST ignore ... reference identifier checks") and
  RFC7671§10.2¶3. That is `danepath`'s to apply; the identifiers here are for the other usages.

Identifiers are `pkix.identity.ReferenceIdentifier`s built by `pkix.identity.reference_identifier` (DNS-ID) and
`pkix.identity.srv_reference_identifier` (SRV-ID). pkix reads only the subjectAltName, never the CN; RFC7671§10.2¶1
calls the CN use deprecated, so a certificate that names the server only in its CN fails the check here.
"""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from pkix.errors import PkixError
from pkix.identity import ReferenceIdentifier, reference_identifier, srv_reference_identifier

from .dnssecbind import BoundStatus, DnssecStatus, normalize
from .errors import CertLedgerError

__all__ = [
    "ReferenceIdError",
    "ReferenceIds",
    "host_reference_ids",
    "srv_reference_ids",
    "tlsa_base_domain",
]

_PROTOCOLS = frozenset({"tcp", "udp", "sctp"})


class ReferenceIdError(CertLedgerError, ValueError):
    """The inputs do not give a reference identifier list the RFCs allow."""


@dataclass(frozen=True, slots=True)
class ReferenceIds:
    """The reference identifiers to check, primary first, and the SNI HostName to send.

    `dane_applies` is False only for an insecure SRV: the TLSA records must not be used, and the identifiers are
    those of RFC7673§4.1¶2.
    """

    references: tuple[ReferenceIdentifier, ...]
    sni: str
    base_domain: str
    dane_applies: bool = True
    notes: tuple[str, ...] = ()

    @property
    def primary(self) -> ReferenceIdentifier:
        return self.references[0]


def _host(name: object) -> str:
    return normalize(name).rstrip(".")


def _dns_id(name: str) -> ReferenceIdentifier:
    try:
        return reference_identifier(name)
    except PkixError as exc:
        raise ReferenceIdError(f"{name!r} is not a usable reference identifier: {exc}") from exc


def _status(value: DnssecStatus | str | BoundStatus) -> DnssecStatus:
    return value.status if isinstance(value, BoundStatus) else DnssecStatus(value)


def tlsa_base_domain(tlsa_owner: object) -> tuple[int, str, str]:
    """(port, protocol, base domain) of a TLSA owner name `_<port>._<proto>.<base>` (RFC 6698 section 3)."""
    labels = normalize(tlsa_owner).rstrip(".").split(".")
    if len(labels) < 3 or not labels[0].startswith("_") or not labels[1].startswith("_"):
        raise ReferenceIdError(f"{tlsa_owner!s} is not a TLSA owner name _<port>._<proto>.<base>")
    port_text, proto = labels[0][1:], labels[1][1:]
    if not port_text.isdigit() or (len(port_text) > 1 and port_text.startswith("0")):
        raise ReferenceIdError(f"{tlsa_owner!s}: the port label is not a decimal port")
    port = int(port_text)
    if not 1 <= port <= 65535:
        raise ReferenceIdError(f"{tlsa_owner!s}: port {port} is outside 1-65535")
    if proto not in _PROTOCOLS:
        raise ReferenceIdError(f"{tlsa_owner!s}: protocol {proto!r} is not tcp, udp or sctp")
    return port, proto, ".".join(labels[2:])


def host_reference_ids(
    tlsa_owner: object,
    host: object,
    *,
    expansion: DnssecStatus | str | BoundStatus | None = None,
) -> ReferenceIds:
    """Reference identifiers for a direct (non-SRV) connection to `host` whose TLSA RRset is at `tlsa_owner`.

    When the TLSA base domain is `host`, it is the one identifier (RFC7671§10.2¶3). When it differs, it must be
    the result of CNAME expansion of `host` and `expansion` must be secure at every stage (RFC7671§7¶2, ¶4);
    then the expanded name is the primary identifier and the SNI. Anything else raises `ReferenceIdError`.
    """
    _, _, base = tlsa_base_domain(tlsa_owner)
    asked = _host(host)
    if base == asked:
        return ReferenceIds((_dns_id(base),), base, base)
    if expansion is None or _status(expansion) is not DnssecStatus.SECURE:
        state = "missing" if expansion is None else _status(expansion).value
        raise ReferenceIdError(
            f"the TLSA base domain {base} is not the host {asked}, and the CNAME expansion status is {state}: "
            "only a secure expansion may change the reference identifier (RFC7671§7¶4)"
        )
    if isinstance(expansion, BoundStatus) and _host(expansion.final_owner or "") != base:
        raise ReferenceIdError(
            f"the expansion status ends at {expansion.final_owner}, not at the TLSA base domain {base}"
        )
    return ReferenceIds(
        (_dns_id(base),),
        base,
        base,
        notes=(f"{asked} expanded securely to {base} (RFC7671§7¶4)",),
    )


def srv_reference_ids(
    service_domain: object,
    target: object,
    srv: DnssecStatus | str | BoundStatus,
    *,
    tlsa_owner: object | None = None,
    service: str | None = None,
) -> ReferenceIds:
    """Reference identifiers for an SRV-located service (RFC 7673).

    `srv` is the security status of the SRV lookup, including any CNAME or DNAME chain (RFC7673§3.1¶3). Secure:
    the target (the TLSA base domain, primary) and the service domain, plus the SRV-ID `_<service>.<domain>` when
    `service` is given (RFC7673§4.1¶3, RFC7671§10.2¶3). Not secure: the service domain alone, never the target
    (RFC7673§4.1¶2), and `dane_applies=False` (RFC7673§3.1¶4). A `tlsa_owner` given must sit under the target.
    """
    domain = _host(service_domain)
    host = _host(target)
    status = _status(srv)
    if status is not DnssecStatus.SECURE:
        return ReferenceIds(
            (_dns_id(domain),),
            domain,
            domain,
            dane_applies=False,
            notes=(
                f"the SRV RRset is {status.value}: the target {host} is not a reference identifier "
                "(RFC7673§4.1¶2) and DANE does not apply (RFC7673§3.1¶4)",
            ),
        )
    if tlsa_owner is not None:
        _, _, base = tlsa_base_domain(tlsa_owner)
        if base != host:
            raise ReferenceIdError(
                f"the TLSA base domain {base} is not the SRV target {host} (RFC7673§3.3¶1)"
            )
    references: list[ReferenceIdentifier] = [_dns_id(host)]
    if domain != host:
        references.append(_dns_id(domain))
    if service is not None:
        try:
            references.append(srv_reference_identifier(f"_{service.lstrip('_')}.{domain}"))
        except PkixError as exc:
            raise ReferenceIdError(f"no SRV-ID for service {service!r}: {exc}") from exc
    return ReferenceIds(tuple(references), host, host)


def names_of(ids: ReferenceIds) -> Sequence[str]:
    """The identifiers as text, primary first; for messages and tests."""
    return [str(r) for r in ids.references]
