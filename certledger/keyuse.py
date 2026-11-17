"""Key usage and extended key usage read off a certificate the log already stored.

The bits are `asn1core.extensions.KeyUsage.names`. Extended key usage is the
KeyPurposeId sequence. A short name is used for the purposes `pkix.usage`
already names; any other purpose stays a dotted OID. `anyExtendedKeyUsage` is
not treated as code signing.

`subordinate-ca` is a stored leaf whose basicConstraints asserts `cA`, whose
key usage asserts `keyCertSign`, and whose issuer name differs from its
subject. A self-issued CA is not in that set. A `cA` certificate with no key
usage extension is not in it either: the filter is the bit, not the CA flag
alone. Nothing here decides that the certificate is trusted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from asn1core import Certificate
from asn1core.extensions import ExtensionError, parse_extended_key_usage, parse_key_usage
from pkix.extensions import KEY_USAGE as KEY_USAGE_OID
from pkix.usage import (
    ANY_EXTENDED_KEY_USAGE,
    ID_KP_CLIENT_AUTH,
    ID_KP_CODE_SIGNING,
    ID_KP_EMAIL_PROTECTION,
    ID_KP_OCSP_SIGNING,
    ID_KP_SERVER_AUTH,
    ID_KP_TIME_STAMPING,
)
from pkix.usage import (
    EXTENDED_KEY_USAGE as EKU_OID,
)

KEY_USAGE_BITS = (
    "digitalSignature",
    "nonRepudiation",
    "keyEncipherment",
    "dataEncipherment",
    "keyAgreement",
    "keyCertSign",
    "cRLSign",
    "encipherOnly",
    "decipherOnly",
)

_PURPOSE_NAMES = {
    ID_KP_SERVER_AUTH: "serverAuth",
    ID_KP_CLIENT_AUTH: "clientAuth",
    ID_KP_CODE_SIGNING: "codeSigning",
    ID_KP_EMAIL_PROTECTION: "emailProtection",
    ID_KP_TIME_STAMPING: "timeStamping",
    ID_KP_OCSP_SIGNING: "OCSPSigning",
    ANY_EXTENDED_KEY_USAGE: "anyExtendedKeyUsage",
}
CODE_SIGNING_OID = ID_KP_CODE_SIGNING
_OID = re.compile(r"\d+(?:\.\d+)+\Z")
_NAME_TO_OID = {name.casefold(): oid for oid, name in _PURPOSE_NAMES.items()}

__all__ = [
    "CODE_SIGNING_OID",
    "EKU_OID",
    "KEY_USAGE_BITS",
    "KEY_USAGE_OID",
    "Usage",
    "canonical_eku",
    "canonical_filter",
    "canonical_usage",
    "purpose_label",
    "usage_of",
]


@dataclass(frozen=True, slots=True)
class Usage:
    """What one signed certificate asserted, plus the subordinate-CA flag."""

    key_usage: tuple[str, ...]
    extended_key_usage: tuple[str, ...]
    subordinate_ca: bool
    code_signing: bool

    def flags(self) -> tuple[str, ...]:
        """Index tokens: `ku:<bit>`, `eku:<oid>`, and `subordinate-ca`."""
        tokens = [f"ku:{bit}" for bit in self.key_usage]
        tokens.extend(f"eku:{oid}" for oid in self.extended_key_usage)
        if self.subordinate_ca:
            tokens.append("subordinate-ca")
        return tuple(tokens)


def usage_of(parsed: Certificate | None, *, ca: bool | None) -> Usage:
    """Key usage and extended key usage from `parsed`.

    `ca` is the basicConstraints flag already read for the signed certificate
    (`EntryRecord.ca`): True, False, or None when the extension was absent or
    unreadable. A missing or unreadable key-usage extension contributes no
    bits. The function does not raise.
    """
    bits: tuple[str, ...] = ()
    purposes: tuple[str, ...] = ()
    if parsed is not None:
        bits = _bits(parsed)
        purposes = _purposes(parsed)
    self_issued = parsed is not None and parsed.issuer == parsed.subject
    subordinate = ca is True and "keyCertSign" in bits and not self_issued
    return Usage(
        key_usage=bits,
        extended_key_usage=purposes,
        subordinate_ca=subordinate,
        code_signing=CODE_SIGNING_OID in purposes,
    )


def canonical_usage(text: str) -> str | None:
    """The `ku:` token for a key-usage bit name, or None when `text` is not one."""
    if text in KEY_USAGE_BITS:
        return f"ku:{text}"
    return None


def canonical_eku(text: str) -> tuple[str, str] | None:
    """`(eku token, query value)` for a short name or a dotted purpose id."""
    folded = text.strip()
    oid = _NAME_TO_OID.get(folded.casefold())
    if oid is None and _OID.fullmatch(folded):
        oid = folded
    if oid is None:
        return None
    return f"eku:{oid}", purpose_label(oid)


def canonical_filter(text: str) -> tuple[str, str] | None:
    """`(flag, query value)` for the two named views."""
    if text == "subordinate-ca":
        return "subordinate-ca", text
    if text == "code-signing":
        return f"eku:{CODE_SIGNING_OID}", text
    return None


def purpose_label(oid: str) -> str:
    """The short name when `pkix.usage` names this purpose, otherwise the OID."""
    return _PURPOSE_NAMES.get(oid, oid)


def _bits(parsed: Certificate) -> tuple[str, ...]:
    extension = parsed.extension(KEY_USAGE_OID)
    if extension is None:
        return ()
    try:
        usage = parse_key_usage(extension.value)
    except ExtensionError:
        return ()
    return usage.names


def _purposes(parsed: Certificate) -> tuple[str, ...]:
    extension = parsed.extension(EKU_OID)
    if extension is None:
        return ()
    try:
        found = parse_extended_key_usage(extension.value)
    except ExtensionError:
        return ()
    return tuple(".".join(str(part) for part in oid) for oid in found)
