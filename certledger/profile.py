"""`cl.profile-findings`: where a certificate a CA put into a log departs from the RFC 5280 profile.

A monitor does not reject what a log accepted - the log hashed those bytes, and the walk must go on (the
same rule `entries.py` keeps for DER strictness). What it can do is say, per certificate, which conforming-CA
requirement the issuer did not meet, with the paragraph that states it. Every result here is a
`ProfileFinding`; nothing raises on a certificate's content, and a rule that could not be evaluated (an
extension that does not decode, a signature this stack cannot check) is recorded in `unknown`, never as a
pass.

Rules implemented, each re-read through primarysource on 2026-11-14:

- RFC5280§4.2.1.6¶6 (MUST): a dNSName is an IA5String in the preferred name syntax of RFC1034§3.5 as
  modified by RFC1123§2.1 (a label may start with a digit): labels of letters, digits and interior hyphens,
  63 characters or less. A dNSName of " " MUST NOT be used. `names.py` indexes `_` and edge hyphens today; this
  module is where they are flagged, and `ProfileReport.conforming_dns_names` is the set that passes.
  Wildcards: RFC5280§4.2.1.6¶13 leaves their semantics to applications, so a left-most label of exactly
  `*` is not judged against the label grammar; every other label still is, and a `*` anywhere else is a
  finding.
- RFC5280§4.2.1.6¶12 (MUST): the extension has at least one entry and no empty GeneralName.
- RFC5280§4.2.1.6¶3 (MUST): an empty subject requires a critical subjectAltName; with a non-empty subject
  the extension SHOULD be non-critical.
- RFC5280§4.2.1.9¶2 (MUST NOT, and RFC5280§4.2.1.3¶11): keyCertSign without cA.
- RFC5280§4.2.1.9¶4 (MUST): a CA certificate whose key validates certificate signatures includes
  basicConstraints and marks it critical. "Validates certificate signatures" is read as cA asserted with
  keyUsage absent or asserting keyCertSign, or keyCertSign asserted at all.
- RFC5280§4.2.1.9¶5 (MUST NOT): pathLenConstraint unless cA is asserted and the key usage extension asserts
  keyCertSign. Read literally, so pathLenConstraint with no keyUsage extension is a finding.
- RFC5280§4.2.1.10¶1 (MUST, CA certificates only), ¶3 (MUST be critical, MUST NOT be an empty sequence,
  SHOULD NOT constrain x400Address, ediPartyName or registeredID) and ¶5 (minimum MUST be zero, maximum MUST
  be absent).
- RFC5280§4.2.1.1¶2 (MUST): keyIdentifier present, except in a self-signed certificate and - since
  RFC9925§3.3¶3 updated RFC 5280 - in an unsigned one. ¶5 (MUST): the extension is non-critical. ¶3
  (SHOULD): when the issuer's certificate is supplied and has an established subject key identifier, the
  keyIdentifier is that identifier.
- The key usage bits an algorithm's own document forbids, as `pkix.extensions.check_certificate_key_usage`
  enforces them; the finding's `ref` is the citation pkix gives.

Updates to RFC 5280 checked for these rules: RFC 9549 replaces §7.2 (IDNs: U-labels go in as A-labels, which
the LDH grammar already admits) and §4.2.1.10's mailbox paragraph, neither of which changes a rule above;
RFC 9925 §3.3 adds the unsigned exemption to §4.2.1.1; RFC 6818, 9598, 9608, 9618 and 10007 touch other
sections. A-label validity under IDNA2008 is not checked here.
"""

from __future__ import annotations

import hashlib
import re
import string
from dataclasses import dataclass

import sigwire.verify
from asn1core import Asn1Error, Certificate, Node, TagClass, decode, names_equal
from asn1core.extensions import (
    parse_authority_key_identifier,
    parse_subject_key_identifier,
)
from pkix.errors import (
    KeyUsageInconsistent,
    PkixError,
    SignatureInvalid,
    UnsignedCertificate,
)
from pkix.extensions import (
    check_certificate_key_usage,
    parse_basic_constraints,
    parse_key_usage,
)
from pkix.names import parse_name_constraints
from pkix.validity import check_signature_with_spki

from .entries import EntryRecord, _parse_lenient

__all__ = [
    "ProfileFinding",
    "ProfileReport",
    "dns_name_conforms",
    "entry_profile_findings",
    "profile_findings",
]

AUTHORITY_KEY_IDENTIFIER = "2.5.29.35"
SUBJECT_KEY_IDENTIFIER = "2.5.29.14"
KEY_USAGE = "2.5.29.15"
SUBJECT_ALT_NAME = "2.5.29.17"
BASIC_CONSTRAINTS = "2.5.29.19"
NAME_CONSTRAINTS = "2.5.29.30"

MAX_LABEL_OCTETS = 63  # RFC1034§3.5¶14
_LET_DIG = frozenset(string.ascii_letters + string.digits)
_LDH = _LET_DIG | {"-"}
_DNS_NAME_TAG = 2
_LEGACY_CONSTRAINT_FORMS = ("x400Address", "ediPartyName", "registeredID")
_CITE = re.compile(r"\(([^()]*sec\.[^()]*)\)\s*$")


@dataclass(frozen=True, slots=True)
class ProfileFinding:
    """One profile rule a certificate does not meet, or could not be checked against.

    `rule` is a stable short name to count by, `ref` the paragraph that states the rule, `level` the
    requirement keyword as the paragraph uses it (`MUST`, `MUST NOT`, `SHOULD`, `SHOULD NOT`) or `UNKNOWN`
    when the rule could not be evaluated, and `value` the offending name or field where there is one.
    """

    rule: str
    ref: str
    level: str
    message: str
    value: str = ""


@dataclass(frozen=True, slots=True)
class ProfileReport:
    """Every profile finding for one certificate, and which of its dNSNames are in preferred name syntax."""

    certificate_sha256: bytes
    findings: tuple[ProfileFinding, ...]
    unknown: tuple[ProfileFinding, ...]
    conforming_dns_names: tuple[str, ...] = ()
    nonconforming_dns_names: tuple[bytes, ...] = ()

    @property
    def rules(self) -> tuple[str, ...]:
        return tuple(finding.rule for finding in self.findings)


def _label_conforms(label: str) -> bool:
    """RFC1034§3.5¶7-¶14 with RFC1123§2.1¶1: let-dig first, let-dig last, LDH between, at most 63."""
    return (
        0 < len(label) <= MAX_LABEL_OCTETS
        and label[0] in _LET_DIG
        and label[-1] in _LET_DIG
        and set(label) <= _LDH
    )


def dns_name_conforms(name: str) -> bool:
    """Whether one dNSName is in preferred name syntax (RFC5280§4.2.1.6¶6), a whole `*` first label allowed.

    The `*` allowance is RFC5280§4.2.1.6¶13, which leaves wildcard semantics to the application; the rest of
    the name must conform on its own. `" "` is a legal domain name in RFC1034§3.5¶5 and is refused here
    because RFC5280§4.2.1.6¶6 says it MUST NOT be used.
    """
    labels = name.split(".")
    if len(labels) > 1 and labels[0] == "*":
        labels = labels[1:]
    return all(_label_conforms(label) for label in labels)


class _Collector:
    def __init__(self) -> None:
        self.findings: list[ProfileFinding] = []
        self.unknown: list[ProfileFinding] = []

    def add(self, rule: str, ref: str, level: str, message: str, value: str = "") -> None:
        self.findings.append(ProfileFinding(rule, ref, level, message, value))

    def cannot(self, rule: str, ref: str, failure: Exception | str) -> None:
        detail = failure if isinstance(failure, str) else f"{type(failure).__name__}: {failure}"
        self.unknown.append(ProfileFinding(rule, ref, "UNKNOWN", detail))


def _san_entries(value: bytes) -> list[Node] | None:
    try:
        node, end = decode(value, der=False)
    except Asn1Error:
        return None
    if end != len(value) or node.tag.number != 16 or not node.constructed:
        return None
    return list(node.children)


def _check_san(
    certificate: Certificate, out: _Collector
) -> tuple[tuple[str, ...], tuple[bytes, ...]]:
    san = certificate.extension(SUBJECT_ALT_NAME)
    subject_empty = not certificate.subject.rdnsets
    if subject_empty and (san is None or not san.critical):
        out.add(
            "san-critical-for-empty-subject",
            "RFC5280§4.2.1.6¶3",
            "MUST",
            "the subject is an empty sequence, so the CA MUST include a subjectAltName marked critical"
            + (" (it is absent)" if san is None else " (it is not critical)"),
        )
    if san is None:
        return (), ()
    if not subject_empty and san.critical:
        out.add(
            "san-noncritical-with-subject",
            "RFC5280§4.2.1.6¶3",
            "SHOULD",
            "subjectAltName is critical although the subject is not empty",
        )
    entries = _san_entries(san.value)
    if entries is None:
        out.cannot(
            "dnsname-preferred-syntax", "RFC5280§4.2.1.6¶6", "subjectAltName does not decode"
        )
        return (), ()
    if not entries:
        out.add(
            "san-empty-sequence",
            "RFC5280§4.2.1.6¶12",
            "MUST",
            "subjectAltName is present but contains no entry",
        )
    good: dict[str, None] = {}
    bad: list[bytes] = []
    for entry in entries:
        if entry.tag.tag_class is not TagClass.context:
            continue
        if not entry.constructed and not entry.payload:
            out.add(
                "san-empty-generalname",
                "RFC5280§4.2.1.6¶12",
                "MUST NOT",
                f"subjectAltName contains an empty GeneralName [{entry.tag.number}]",
            )
            if entry.tag.number == _DNS_NAME_TAG:
                bad.append(b"")
            continue
        if entry.tag.number != _DNS_NAME_TAG or entry.constructed:
            continue
        raw = entry.payload or b""
        try:
            text = raw.decode("ascii")
        except UnicodeDecodeError:
            out.add(
                "dnsname-not-ia5",
                "RFC5280§4.2.1.6¶6",
                "MUST",
                "dNSName is not IA5String content; an IDN MUST be stored as A-labels (RFC9549§2.3)",
                raw.hex(),
            )
            bad.append(raw)
            continue
        if text == " ":
            out.add(
                "dnsname-space",
                "RFC5280§4.2.1.6¶6",
                "MUST NOT",
                'a dNSName of " " MUST NOT be used',
                text,
            )
            bad.append(raw)
        elif not dns_name_conforms(text):
            out.add(
                "dnsname-preferred-syntax",
                "RFC5280§4.2.1.6¶6",
                "MUST",
                "dNSName is not in the preferred name syntax of RFC1034§3.5 as modified by RFC1123§2.1",
                text,
            )
            bad.append(raw)
        else:
            good[text.lower()] = None
    return tuple(good), tuple(bad)


def _check_basic_constraints(certificate: Certificate, out: _Collector) -> None:
    bc_ext = certificate.extension(BASIC_CONSTRAINTS)
    ku_ext = certificate.extension(KEY_USAGE)
    try:
        basic = parse_basic_constraints(bc_ext)
    except PkixError as failure:
        out.cannot("basic-constraints", "RFC5280§4.2.1.9¶7", failure)
        return
    try:
        usage = parse_key_usage(ku_ext)
    except PkixError as failure:
        out.cannot("key-usage", "RFC5280§4.2.1.3", failure)
        return
    ca = basic is not None and basic.ca
    cert_sign = usage is not None and "keyCertSign" in usage
    if cert_sign and not ca:
        out.add(
            "keycertsign-without-ca",
            "RFC5280§4.2.1.9¶2",
            "MUST NOT",
            "keyUsage asserts keyCertSign but basicConstraints does not assert cA"
            + (" (the extension is absent)" if basic is None else ""),
        )
    signs_certificates = cert_sign or (ca and usage is None)
    if signs_certificates and bc_ext is not None and ca and not bc_ext.critical:
        out.add(
            "basic-constraints-critical",
            "RFC5280§4.2.1.9¶4",
            "MUST",
            "basicConstraints in a CA certificate whose key validates certificate signatures is not critical",
        )
    if basic is not None and basic.path_length is not None and not (ca and cert_sign):
        out.add(
            "pathlen-without-ca-keycertsign",
            "RFC5280§4.2.1.9¶5",
            "MUST NOT",
            "pathLenConstraint is present but "
            + (
                "cA is not asserted"
                if not ca
                else "the key usage extension does not assert keyCertSign"
            ),
            str(basic.path_length),
        )
    try:
        check_certificate_key_usage(certificate)
    except KeyUsageInconsistent as failure:
        cite = _CITE.search(str(failure))
        out.add(
            "key-usage-algorithm",
            cite.group(1) if cite else "pkix.extensions.check_certificate_key_usage",
            "MUST NOT",
            str(failure),
        )
    except PkixError as failure:
        out.cannot("key-usage-algorithm", "pkix.extensions.check_certificate_key_usage", failure)


def _check_name_constraints(certificate: Certificate, out: _Collector) -> None:
    ext = certificate.extension(NAME_CONSTRAINTS)
    if ext is None:
        return
    try:
        basic = parse_basic_constraints(certificate.extension(BASIC_CONSTRAINTS))
    except PkixError:
        basic = None
    if basic is None or not basic.ca:
        out.add(
            "name-constraints-in-non-ca",
            "RFC5280§4.2.1.10¶1",
            "MUST",
            "nameConstraints MUST be used only in a CA certificate, and this one does not assert cA",
        )
    if not ext.critical:
        out.add(
            "name-constraints-critical",
            "RFC5280§4.2.1.10¶3",
            "MUST",
            "nameConstraints is not marked critical",
        )
    try:
        node, end = decode(ext.value, der=False)
    except Asn1Error as failure:
        out.cannot("name-constraints-syntax", "RFC5280§4.2.1.10¶16", failure)
        return
    if end == len(ext.value) and node.tag.number == 16 and node.constructed and not node.children:
        out.add(
            "name-constraints-empty",
            "RFC5280§4.2.1.10¶3",
            "MUST NOT",
            "nameConstraints is an empty sequence; permittedSubtrees or excludedSubtrees MUST be present",
        )
        return
    try:
        parsed = parse_name_constraints(ext)
    except PkixError as failure:
        out.cannot("name-constraints-syntax", "RFC5280§4.2.1.10¶16", failure)
        return
    if parsed is None:  # pragma: no cover - ext is not None
        return
    for subtrees in (parsed.permitted, parsed.excluded):
        for kind, trees in subtrees.items():
            if kind in _LEGACY_CONSTRAINT_FORMS:
                out.add(
                    "name-constraints-legacy-form",
                    "RFC5280§4.2.1.10¶3",
                    "SHOULD NOT",
                    f"a name constraint is imposed on {kind}",
                    kind,
                )
            for tree in trees:
                if tree.minimum != 0 or tree.maximum is not None:
                    out.add(
                        "name-constraints-minimum-maximum",
                        "RFC5280§4.2.1.10¶5",
                        "MUST",
                        f"a {kind} subtree has minimum {tree.minimum} and maximum {tree.maximum}; "
                        "the minimum MUST be zero and the maximum absent",
                        kind,
                    )


def _self_signed(certificate: Certificate) -> bool | str | None:
    """True if self-signed, "unsigned" for RFC 9925's placeholder, False if not, None if it cannot be told.

    Self-signed is RFC5280§3.2¶16's sense: self-issued, and the signature verifies under the certificate's
    own key. The `LEGACY` policy is used because this is a question about structure, not trust - a SHA-1
    self-signed root is still self-signed.
    """
    if not names_equal(certificate.issuer, certificate.subject):
        return False
    try:
        check_signature_with_spki(
            certificate, certificate.subject_public_key_info, policy=sigwire.verify.LEGACY
        )
    except UnsignedCertificate:
        return "unsigned"
    except SignatureInvalid:
        return False
    except PkixError:
        return None
    return True


def _check_authority_key_identifier(
    certificate: Certificate, issuer: Certificate | None, out: _Collector
) -> None:
    ext = certificate.extension(AUTHORITY_KEY_IDENTIFIER)
    if ext is not None and ext.critical:
        out.add(
            "aki-critical",
            "RFC5280§4.2.1.1¶5",
            "MUST",
            "authorityKeyIdentifier is marked critical; conforming CAs MUST mark it non-critical",
        )
    key_id: bytes | None = None
    if ext is not None:
        try:
            key_id = parse_authority_key_identifier(ext.value).key_identifier
        except Asn1Error as failure:
            out.cannot("aki-keyid-missing", "RFC5280§4.2.1.1¶7", failure)
            return
    if key_id is None:
        exempt = _self_signed(certificate)
        if exempt is None:
            out.cannot(
                "aki-keyid-missing",
                "RFC5280§4.2.1.1¶2",
                "keyIdentifier is absent and whether the certificate is self-signed could not be checked",
            )
        elif exempt is False:
            out.add(
                "aki-keyid-missing",
                "RFC5280§4.2.1.1¶2",
                "MUST",
                "authorityKeyIdentifier keyIdentifier is absent and the certificate is not self-signed"
                + (" (the extension is absent)" if ext is None else ""),
            )
        return
    if issuer is None:
        return
    ski = issuer.extension(SUBJECT_KEY_IDENTIFIER)
    if ski is None:
        return
    try:
        established = parse_subject_key_identifier(ski.value)
    except Asn1Error as failure:
        out.cannot("aki-keyid-established", "RFC5280§4.2.1.1¶3", failure)
        return
    if key_id != established:
        out.add(
            "aki-keyid-established",
            "RFC5280§4.2.1.1¶3",
            "SHOULD",
            "keyIdentifier differs from the issuer certificate's subject key identifier "
            f"({established.hex()}); a CA SHOULD use the previously established identifier",
            key_id.hex(),
        )


def profile_findings(certificate: bytes, *, issuer: bytes | None = None) -> ProfileReport:
    """The RFC 5280 profile findings for one certificate's stored bytes. Never raises on content.

    `issuer` is the issuing CA certificate when the caller has it; it is used only for the
    RFC5280§4.2.1.1¶3 comparison, and a missing issuer leaves that rule unevaluated rather than passed.
    """
    digest = hashlib.sha256(certificate).digest()
    parsed, _, failure = _parse_lenient(certificate)
    if parsed is None:
        return ProfileReport(
            digest,
            (),
            (ProfileFinding("certificate", "RFC5280§4.1", "UNKNOWN", failure or "unreadable"),),
        )
    issuer_parsed = None if issuer is None else _parse_lenient(issuer)[0]
    out = _Collector()
    good, bad = _check_san(parsed, out)
    _check_basic_constraints(parsed, out)
    _check_name_constraints(parsed, out)
    _check_authority_key_identifier(parsed, issuer_parsed, out)
    return ProfileReport(digest, tuple(out.findings), tuple(out.unknown), good, bad)


def entry_profile_findings(record: EntryRecord, *, issuer: bytes | None = None) -> ProfileReport:
    """`profile_findings` over a stored entry; an entry with no certificate is reported as unknown."""
    if record.certificate is None:
        return ProfileReport(
            record.identity,
            (),
            (
                ProfileFinding(
                    "certificate",
                    "RFC5280§4.1",
                    "UNKNOWN",
                    f"entry {record.index} has no readable certificate: {record.parse_issue}",
                ),
            ),
        )
    return profile_findings(record.certificate, issuer=issuer)
