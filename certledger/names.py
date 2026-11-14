"""`cl.names`: which DNS names a logged certificate speaks for, and an index from name to entries.

Names come from the subjectAltName extension and nowhere else (RFC 5280 section 4.2.1.6 gives the
`dNSName` choice; RFC 9525 section 6 is what a client does with it). The subject CN is recorded in its own
field and is never merged into `dns`: a CN is not a service identity under RFC 9525, and an index that mixed
the two would answer "this certificate covers that host" for certificates whose SAN says otherwise.

A name is indexed only if it is ASCII, built of non-empty labels, within the DNS length limits and, where it
has a `*`, has exactly one and it is the whole left-most label (RFC 9525 section 6.3). Anything else is kept
in `invalid` rather than dropped or "fixed", because a certificate presenting `f*.example.org` is a finding
about the CA and silently discarding it would hide the finding. A *presented* U-label is not converted: a raw
UTF-8 dNSName is not valid IA5String content, so it is recorded invalid.

A *reference* name - the host someone asks about - is different (`cl.names-ulabel`). RFC9525§6.3¶3: when it
is an internationalized domain name "the client MUST convert any U-labels ... to A-labels before checking the
domain name or comparing it with others". `reference_name` does that through `pkix.identity.
reference_identifier` (IDNA 2008 via idnawire), which also refuses an `xn--` label that is not a valid
A-label, so `bücher.example` is queried as `xn--bcher-kva.example` and `xn--zz.example` is not queried at all.

For a precert entry the names are the leaf's (`EntryRecord.signed_certificate`, trust model I2): the stored
precertificate is unsigned, and a name only it carries is never indexed (`cl.precert-signed-facts`).

Limits are constants, not parameters, so that a hostile certificate cannot choose its own budget.
"""

from __future__ import annotations

import string
from collections.abc import Iterable
from dataclasses import dataclass

from asn1core import Asn1Error, Certificate, Node, TagClass, decode
from pkix.errors import InvalidReferenceIdentifier
from pkix.identity import reference_identifier

from .entries import EntryRecord, EntryStore, _parse_lenient

__all__ = [
    "MAX_NAMES_PER_CERTIFICATE",
    "NameIndex",
    "NameSet",
    "dns_names",
    "presented_matches",
    "reference_name",
    "wildcard_parents",
]

SAN_OID = (2, 5, 29, 17)
MAX_NAMES_PER_CERTIFICATE = 4096
MAX_NAME_OCTETS = 253
MAX_LABEL_OCTETS = 63
_LABEL_ALPHABET = frozenset(string.ascii_lowercase + string.digits + "-_")
_DNS_NAME_CONTEXT_TAG = 2


@dataclass(frozen=True, slots=True)
class NameSet:
    """The names one certificate presents, split by how far they can be trusted to mean a host."""

    dns: tuple[str, ...]
    invalid: tuple[bytes, ...]
    has_san: bool
    cn: tuple[str, ...]
    truncated: bool = False


def _valid_reference(name: str) -> bool:
    """A name with no wildcard: non-empty LDH-ish labels, no trailing dot, bounded length."""
    if not name or len(name) > MAX_NAME_OCTETS:
        return False
    labels = name.split(".")
    return all(
        0 < len(label) <= MAX_LABEL_OCTETS and set(label) <= _LABEL_ALPHABET for label in labels
    )


def _is_idn(name: str) -> bool:
    return not name.isascii() or any(label.startswith("xn--") for label in name.split("."))


def reference_name(host: str) -> str | None:
    """The name to query for `host`, with U-labels converted to A-labels (RFC9525§6.3¶3), or None if invalid.

    Case is folded first: IDNA 2008 disallows upper-case code points, and RFC9525§6.3¶2 and ¶3 compare as
    case-insensitive ASCII anyway. A name that is all ASCII with no `xn--` label takes the existing check
    unchanged (which admits `_`, seen in logged names). Any other name goes through
    `pkix.identity.reference_identifier`, which converts U-labels and validates A-labels; an IP address or a
    name it refuses is None.
    """
    folded = host.lower()
    if not _is_idn(folded):
        return folded if _valid_reference(folded) else None
    try:
        identifier = reference_identifier(folded)
    except InvalidReferenceIdentifier:
        return None
    if identifier.kind != "DNS-ID" or not _valid_reference(identifier.value):
        return None
    return identifier.value


def _valid_presented(name: str) -> bool:
    """A name as a certificate may present it: RFC 9525 section 6.3 allows `*` only as a whole first label."""
    if name.startswith("*."):
        return "*" not in name[2:] and _valid_reference(name[2:])
    return _valid_reference(name)


def _fold(raw: bytes) -> str | None:
    try:
        text = raw.decode("ascii")
    except UnicodeDecodeError:
        return None
    return text.lower()


def _san_names(extension_value: bytes) -> tuple[list[bytes], bool] | None:
    """(raw dNSName contents, truncated) or None when the extension is not a SEQUENCE of GeneralName."""
    try:
        node, end = decode(extension_value)
    except Asn1Error:
        return None
    if end != len(extension_value) or node.tag.number != 16 or not node.constructed:
        return None
    found: list[bytes] = []
    for child in node.children:
        if len(found) >= MAX_NAMES_PER_CERTIFICATE:
            return found, True
        if _is_dns_name(child):
            found.append(child.payload or b"")
    return found, False


def _is_dns_name(node: Node) -> bool:
    return (
        node.tag.tag_class is TagClass.context
        and node.tag.number == _DNS_NAME_CONTEXT_TAG
        and not node.constructed
    )


def dns_names(certificate: bytes) -> NameSet:
    """Names a certificate presents. Never raises: an unreadable certificate has no names and says so."""
    parsed, _, _ = _parse_lenient(certificate)
    return names_of(parsed)


def names_of(parsed: Certificate | None) -> NameSet:
    """Names a parsed certificate presents; `EntryRecord.signed_certificate()` is what the index passes."""
    if parsed is None:
        return NameSet(dns=(), invalid=(), has_san=False, cn=())
    cn = parsed.subject.values("2.5.4.3")
    san = next((ext for ext in parsed.extensions if ext.oid == SAN_OID), None)
    if san is None:
        return NameSet(dns=(), invalid=(), has_san=False, cn=cn)
    read = _san_names(san.value)
    if read is None:
        return NameSet(dns=(), invalid=(san.value,), has_san=True, cn=cn)
    raws, truncated = read
    good: dict[str, None] = {}
    bad: list[bytes] = []
    for raw in raws:
        folded = _fold(raw)
        if folded is None or not _valid_presented(folded):
            bad.append(raw)
        else:
            good[folded] = None
    return NameSet(dns=tuple(good), invalid=tuple(bad), has_san=True, cn=cn, truncated=truncated)


def wildcard_parents(host: str) -> tuple[str, ...]:
    """The wildcard presented names that would cover `host`: exactly one, since `*` is exactly one label."""
    _, _, rest = host.lower().partition(".")
    return (f"*.{rest}",) if rest else ()


def presented_matches(presented: str, reference: str) -> bool:
    """RFC 9525 section 6.3 matching of one presented name against one reference name."""
    presented = presented.lower()
    converted = reference_name(reference)
    if not _valid_presented(presented) or converted is None:
        return False
    reference = converted
    if not presented.startswith("*."):
        return presented == reference
    head, _, tail = reference.partition(".")
    return bool(head) and tail == presented[2:]


class NameIndex:
    """Name to entries over a store, deduplicated by certificate identity. Built from stored bytes only."""

    def __init__(self, store: EntryStore) -> None:
        self._exact: dict[str, dict[bytes, list[EntryRecord]]] = {}
        self.cn_only = 0
        for record in store.entries():
            names = names_of(record.signed_certificate())
            if not names.has_san and names.cn:
                self.cn_only += 1
            for name in names.dns:
                self._exact.setdefault(name, {}).setdefault(record.identity, []).append(record)

    def by_name(self, name: str) -> dict[bytes, tuple[EntryRecord, ...]]:
        """Identity to every entry that carries it, for certificates whose SAN lists exactly `name`.

        `name` is converted as a reference name first (RFC9525§6.3¶3), so a U-label host finds its A-label.
        A wildcard presented name (`*.example`) is looked up as written.
        """
        key = name.lower() if name.startswith("*.") else reference_name(name)
        if key is None:
            return {}
        return {identity: tuple(rows) for identity, rows in self._exact.get(key, {}).items()}

    def covering(self, host: str) -> tuple[dict[bytes, tuple[EntryRecord, ...]], ...]:
        """(exact hits, wildcard hits) for a host. Wildcard hits are labelled by being in the second map."""
        reference = reference_name(host)
        if reference is None:
            return ({}, {})
        exact = self.by_name(reference)
        wild: dict[bytes, tuple[EntryRecord, ...]] = {}
        for parent in wildcard_parents(reference):
            wild.update(self.by_name(parent))
        return (exact, wild)

    def names(self) -> Iterable[str]:
        return sorted(self._exact)
