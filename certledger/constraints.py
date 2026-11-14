"""`cl.name-constraints`: which names in an issued certificate its issuing CA certificate does not allow.

`cag.py` names "whose name constraints are violated" as one of the questions the CA layer exists to answer;
this module answers it for one issuing CA certificate and one certificate it issued. The rules are RFC 5280:

- RFC5280§4.2.1.10¶1: the extension "indicates a name space within which all subject names in subsequent
  certificates in a certification path MUST be located", it applies to the subject distinguished name and to
  the subject alternative names, and only to name forms that are present.
- RFC5280§4.2.1.10¶3: "Any name matching a restriction in the excludedSubtrees field is invalid regardless of
  information appearing in the permittedSubtrees."
- RFC5280§4.2.1.10¶4: where a constraint covers a name form that appears in the subsequent certificate, the
  application "MUST either process the constraint or reject the certificate". A monitor rejects nothing, so a
  constraint that cannot be processed is recorded as UNKNOWN for that name - never as satisfied (I8: an
  unverifiable fact is unknown, not absent).
- RFC5280§4.2.1.10¶2: constraints are not applied to self-issued certificates unless the certificate is the
  final one in the path. A self-issued CA certificate is reported as exempt, not as satisfied.
- RFC 9549 §2.2 removes the mailbox form of an rfc822Name constraint, and §2.3 makes DNS comparison a
  case-insensitive exact match label by label; both are how `pkix.names` already reads them.

**Constraints belong to an issuing certificate, not to a key.** A cross-signed key appears in several CA
certificates, each with its own (or no) nameConstraints extension, and the issued certificate is constrained by
whichever of those certificates a path runs through. So this module takes the issuer's certificate bytes, and
a key with two issuing certificates gets two answers - which is also why the CA graph, keyed by SPKI, cannot
hold the verdict on a node.

This is one hop: the issuer's own extension against the certificate it issued. The running state over a whole
path (RFC5280§6.1.4(g), intersect permitted and union excluded) is `pkix.names.NameConstraints.restrict`,
which `inherited` lets a caller feed in. Findings are data; nothing here raises on a certificate's content.
"""

from __future__ import annotations

import hashlib
import ipaddress
from dataclasses import dataclass
from enum import StrEnum

from asn1core import Certificate, names_equal
from pkix.errors import MalformedExtension, PkixError, UnsupportedConstraint
from pkix.extensions import parse_basic_constraints
from pkix.names import (
    GeneralName,
    NameConstraints,
    certificate_names,
    check_certificate,
    constraint_holds,
    parse_name_constraints,
)

from .entries import EntryRecord, _parse_lenient

__all__ = [
    "ConstraintStatus",
    "NameConstraintFinding",
    "NameConstraintReport",
    "check_entry_constraints",
    "check_name_constraints",
]

NAME_CONSTRAINTS = "2.5.29.30"
REF_LOCATED = "RFC5280§4.2.1.10¶1"
REF_EXCLUDED = "RFC5280§4.2.1.10¶3"
REF_PROCESS_OR_REJECT = "RFC5280§4.2.1.10¶4"
REF_SELF_ISSUED = "RFC5280§4.2.1.10¶2"


class ConstraintStatus(StrEnum):
    """The answer for one (issuing certificate, issued certificate) pair."""

    UNCONSTRAINED = "unconstrained"  # the issuer carries no nameConstraints extension
    SATISFIED = "satisfied"  # every name was compared and every comparison held
    VIOLATED = "violated"  # at least one name is outside permitted or inside excluded
    UNKNOWN = (
        "unknown"  # nothing violated, but at least one name or certificate could not be judged
    )
    EXEMPT_SELF_ISSUED = (
        "exempt-self-issued"  # RFC5280§4.2.1.10¶2, unless it is the final certificate
    )


@dataclass(frozen=True, slots=True)
class NameConstraintFinding:
    """One name of the issued certificate and why it is not inside the issuer's name space.

    `reason` is `not_permitted` (RFC5280§4.2.1.10¶1), `excluded` (¶3) or `unknown` (¶4: the constraint or the
    name could not be processed; `detail` says why). `value` is a printable rendering of the name: the string
    for the IA5String forms, the address for iPAddress, RFC 4514 text for directoryName.
    """

    kind: str
    value: str
    reason: str
    ref: str
    detail: str = ""


@dataclass(frozen=True, slots=True)
class NameConstraintReport:
    """The verdict for one issuing certificate over one certificate it issued."""

    issuer_certificate_sha256: bytes | None
    issuer_spki_sha256: bytes | None
    status: ConstraintStatus
    findings: tuple[NameConstraintFinding, ...] = ()
    names_checked: int = 0
    detail: str = ""

    @property
    def violations(self) -> tuple[NameConstraintFinding, ...]:
        return tuple(f for f in self.findings if f.reason != "unknown")

    @property
    def unknown(self) -> tuple[NameConstraintFinding, ...]:
        return tuple(f for f in self.findings if f.reason == "unknown")


def _render(name: GeneralName) -> str:
    value = name.value
    if isinstance(value, str):
        return value
    if isinstance(value, bytes):
        if name.kind == "iPAddress" and len(value) in (4, 16):
            return str(ipaddress.ip_address(value))
        return value.hex()
    try:
        return value.rfc4514()
    except Exception:  # a rendering failure must not hide the finding
        return value.raw.hex()


def _judge(name: GeneralName, constraints: NameConstraints) -> NameConstraintFinding | None:
    """One name against the constraints: None when it holds, a finding when it does not or cannot be told."""
    try:
        if constraint_holds(name, constraints):
            return None
        excluded_only = NameConstraints(permitted={}, excluded=constraints.excluded)
        if not constraint_holds(name, excluded_only):
            return NameConstraintFinding(name.kind, _render(name), "excluded", REF_EXCLUDED)
        return NameConstraintFinding(name.kind, _render(name), "not_permitted", REF_LOCATED)
    except (UnsupportedConstraint, MalformedExtension) as failure:
        return NameConstraintFinding(
            name.kind,
            _render(name),
            "unknown",
            REF_PROCESS_OR_REJECT,
            f"{type(failure).__name__}: {failure}",
        )


def _report(
    issuer: Certificate | None,
    status: ConstraintStatus,
    detail: str = "",
    findings: tuple[NameConstraintFinding, ...] = (),
    names_checked: int = 0,
) -> NameConstraintReport:
    return NameConstraintReport(
        issuer_certificate_sha256=None if issuer is None else hashlib.sha256(issuer.raw).digest(),
        issuer_spki_sha256=None
        if issuer is None
        else hashlib.sha256(issuer.subject_public_key_info).digest(),
        status=status,
        findings=findings,
        names_checked=names_checked,
        detail=detail,
    )


def check_name_constraints(
    issuer_certificate: bytes,
    issued_certificate: bytes,
    *,
    final: bool | None = None,
    inherited: NameConstraints | None = None,
) -> NameConstraintReport:
    """Every name of `issued_certificate` that `issuer_certificate`'s name constraints do not allow.

    Both are certificate DER as stored, read strict-DER first and leniently after (as `entries.py` does), never
    re-encoded. `final` says whether the issued certificate ends its path, which only matters when it is
    self-issued (RFC5280§4.2.1.10¶2); None means "not known", and a self-issued CA certificate is then
    exempt, a self-issued end-entity certificate is checked. `inherited` is the running constraint state from
    certificates above the issuer, combined with the issuer's own by RFC5280§6.1.4(g).

    The issued certificate's issuer name must match the issuing certificate's subject (RFC 5280 section 7.1
    comparison); a pair that does not chain is UNKNOWN, since the constraint of a certificate that is not in
    the path says nothing about the issued one.
    """
    issuer, _, issuer_failure = _parse_lenient(issuer_certificate)
    if issuer is None:
        return _report(
            None, ConstraintStatus.UNKNOWN, f"issuer certificate unreadable: {issuer_failure}"
        )
    issued, _, issued_failure = _parse_lenient(issued_certificate)
    if issued is None:
        return _report(
            issuer, ConstraintStatus.UNKNOWN, f"issued certificate unreadable: {issued_failure}"
        )
    if not names_equal(issued.issuer, issuer.subject):
        return _report(
            issuer,
            ConstraintStatus.UNKNOWN,
            "the issued certificate's issuer name does not match the issuing certificate's subject",
        )
    try:
        own = parse_name_constraints(issuer.extension(NAME_CONSTRAINTS))
    except PkixError as failure:
        return _report(
            issuer,
            ConstraintStatus.UNKNOWN,
            f"{REF_PROCESS_OR_REJECT}: the issuer's nameConstraints cannot be processed: {failure}",
        )
    if own is None and inherited is None:
        return _report(issuer, ConstraintStatus.UNCONSTRAINED)
    constraints = (inherited or NameConstraints()).restrict(own or NameConstraints())
    if issued.self_issued and (final is False or (final is None and _is_ca(issued))):
        return _report(issuer, ConstraintStatus.EXEMPT_SELF_ISSUED, REF_SELF_ISSUED)
    try:
        names = certificate_names(issued, constraints)
    except PkixError as failure:
        return _report(
            issuer,
            ConstraintStatus.UNKNOWN,
            f"{REF_PROCESS_OR_REJECT}: the issued certificate's names cannot be read: {failure}",
        )
    findings = _findings(issued, names, constraints)
    if any(f.reason != "unknown" for f in findings):
        status = ConstraintStatus.VIOLATED
    elif findings:
        status = ConstraintStatus.UNKNOWN
    else:
        status = ConstraintStatus.SATISFIED
    return _report(issuer, status, findings=findings, names_checked=len(names))


def _is_ca(certificate: Certificate) -> bool:
    try:
        basic = parse_basic_constraints(certificate.extension("2.5.29.19"))
    except PkixError:
        return False
    return basic is not None and basic.ca


def _findings(
    issued: Certificate, names: list[GeneralName], constraints: NameConstraints
) -> tuple[NameConstraintFinding, ...]:
    """pkix's whole-certificate answer when it has one, and a name-by-name reading when it does not.

    `pkix.names.check_certificate` raises at the first name it cannot process, which for a monitor would lose
    every other name's answer. So it is asked first, and only when it refuses is each name judged on its own,
    the unprocessable ones becoming UNKNOWN (RFC5280§4.2.1.10¶4) and the rest compared as usual.
    """
    try:
        violations = check_certificate(issued, constraints, final=True)
    except PkixError:
        return tuple(f for f in (_judge(name, constraints) for name in names) if f is not None)
    return tuple(
        NameConstraintFinding(
            v.name.kind,
            _render(v.name),
            v.reason,
            REF_EXCLUDED if v.reason == "excluded" else REF_LOCATED,
        )
        for v in violations
    )


def check_entry_constraints(
    issuer_certificate: bytes, record: EntryRecord, *, final: bool | None = None
) -> NameConstraintReport:
    """`check_name_constraints` over a stored entry's certificate; an entry with no certificate is UNKNOWN."""
    if record.certificate is None:
        return NameConstraintReport(
            issuer_certificate_sha256=hashlib.sha256(issuer_certificate).digest(),
            issuer_spki_sha256=None,
            status=ConstraintStatus.UNKNOWN,
            detail=f"entry {record.index} has no readable certificate: {record.parse_issue}",
        )
    return check_name_constraints(issuer_certificate, record.certificate, final=final)
