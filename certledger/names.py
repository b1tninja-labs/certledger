"""`cl.names`: which DNS names a logged certificate speaks for, and an index from name to entries.

Names come from the subjectAltName extension and nowhere else (RFC 5280 section 4.2.1.6 gives the
`dNSName` choice; RFC 9525 section 6 is what a client does with it). The subject CN is recorded in its own
field and is never merged into `dns`: a CN is not a service identity under RFC 9525, and an index that mixed
the two would answer "this certificate covers that host" for certificates whose SAN says otherwise.

A name is indexed only if it is ASCII, built of non-empty labels, within the DNS length limits and, where it
has a `*`, has exactly one and it is the whole left-most label (RFC 9525 section 6.3). Anything else is kept
in `invalid` rather than dropped or "fixed", because a certificate presenting `f*.example.org` is a finding
about the CA and silently discarding it would hide the finding. U-labels are not converted to A-labels here:
a raw UTF-8 dNSName is not valid IA5String content, so it is recorded invalid.

Limits are constants, not parameters, so that a hostile certificate cannot choose its own budget.
"""

from __future__ import annotations

import string
from collections.abc import Iterable
from dataclasses import dataclass

from asn1core import Asn1Error, Node, TagClass, decode, subject

from .entries import EntryRecord, EntryStore, _parse_lenient

__all__ = [
    "MAX_NAMES_PER_CERTIFICATE",
    "NameIndex",
    "NameSet",
    "dns_names",
    "presented_matches",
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
    if parsed is None:
        return NameSet(dns=(), invalid=(), has_san=False, cn=())
    cn = _subject_common_names(certificate)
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


def _subject_common_names(certificate: bytes) -> tuple[str, ...]:
    try:
        return subject(certificate, der=False).values("2.5.4.3")
    except Asn1Error:
        return ()


def wildcard_parents(host: str) -> tuple[str, ...]:
    """The wildcard presented names that would cover `host`: exactly one, since `*` is exactly one label."""
    _, _, rest = host.lower().partition(".")
    return (f"*.{rest}",) if rest else ()


def presented_matches(presented: str, reference: str) -> bool:
    """RFC 9525 section 6.3 matching of one presented name against one reference name."""
    presented, reference = presented.lower(), reference.lower()
    if not _valid_presented(presented) or not _valid_reference(reference):
        return False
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
            if record.certificate is None:
                continue
            names = dns_names(record.certificate)
            if not names.has_san and names.cn:
                self.cn_only += 1
            for name in names.dns:
                self._exact.setdefault(name, {}).setdefault(record.identity, []).append(record)

    def by_name(self, name: str) -> dict[bytes, tuple[EntryRecord, ...]]:
        """Identity to every entry that carries it, for certificates whose SAN lists exactly `name`."""
        return {key: tuple(rows) for key, rows in self._exact.get(name.lower(), {}).items()}

    def covering(self, host: str) -> tuple[dict[bytes, tuple[EntryRecord, ...]], ...]:
        """(exact hits, wildcard hits) for a host. Wildcard hits are labelled by being in the second map."""
        exact = self.by_name(host)
        wild: dict[bytes, tuple[EntryRecord, ...]] = {}
        for parent in wildcard_parents(host):
            wild.update(self.by_name(parent))
        return (exact, wild)

    def names(self) -> Iterable[str]:
        return sorted(self._exact)
