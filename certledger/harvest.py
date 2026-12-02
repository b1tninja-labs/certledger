"""Issuer-first work order over entries that are already stored.

`cl.issuer-harvest-order`. HARVEST-PLAN.md ("Leaf collection for weak-key screening") orders
the work by issuer. RFC 9162 section 5 has no search-by-issuer message, so a log cannot be
asked for one CA's leaves. This module does not fetch. It reads stored entries and returns
an order in which every issuer certificate precedes the leaves that name it.

Sub-CA certificates come from each entry's chain first (RFC 6962 section 3.1, RFC 9162
section 5.6), including CAs that were never logged as entries of their own. A logged CA is
included too, so its certificate still precedes the leaves it issued. A leaf is partitioned
by the issuer SPKI `attribution.attribute_bytes` proved, labelled `signed`, and otherwise by
the SPKI the chain asserted, labelled `chain-asserted`. Trust model I2: a chain-asserted
label records the unsigned chain. It is not evidence of who issued the certificate.
"""

from __future__ import annotations

import enum
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field

import sigwire.verify
from asn1core import Asn1Error, Certificate, parse_certificate
from asn1core.extensions import parse_extended_key_usage
from ctspy import entry as ctentry
from ctspy.errors import CtspyError

from .attribution import (
    PRECERT_SIGNING_EKU,
    Attribution,
    LinkStatus,
    Verdict,
    attribute_bytes,
)
from .entries import EntryRecord, certificate_ca_flag
from .harvestio import Cle1Record

__all__ = [
    "IssuerCertificate",
    "IssuerKind",
    "PartitionedLeaf",
    "StoredEntry",
    "issuer_order",
]

_EXTENDED_KEY_USAGE = "2.5.29.37"


class IssuerKind(enum.StrEnum):
    """How an issuer SPKI was obtained for one certificate or leaf.

    `SIGNED` means `attribute_bytes` verified that key over the stored octets. For a
    chain link, the same word means the parent key verified the child. `CHAIN_ASSERTED`
    means the chain named that key and the signature check did not verify it.
    """

    SIGNED = "signed"
    CHAIN_ASSERTED = "chain-asserted"


@dataclass(frozen=True, slots=True)
class IssuerCertificate:
    """One issuing certificate taken from stored bytes, ahead of the leaves that name it.

    `certificate` is the stored DER, unchanged. `spki_sha256` is SHA-256 over its SPKI.
    `issuer_spki_sha256` and `kind` describe who issued this certificate, when the chain
    or a logged copy said so. A chain that ends here leaves both empty: the final
    certificate's self-signature is not a chain link. `indices` are the log indices of
    the entries whose chain or logged certificate carried these bytes, in ascending order.
    The same DER is one item however many entries carried it.
    """

    certificate: bytes
    spki_sha256: bytes
    issuer_spki_sha256: bytes | None
    kind: IssuerKind | None
    indices: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class PartitionedLeaf:
    """One stored entry, assigned to the issuer SPKI it will be screened under.

    `leaf` and `extra` are the bytes the caller passed in. `kind` is `SIGNED` when
    attribution proved `issuer_spki_sha256`, and `CHAIN_ASSERTED` when only the chain
    named it. Both are `None` when neither value could be read; the entry is still
    present, so an unread issuer is not reported as a leaf that had no issuer.
    """

    index: int
    leaf: bytes
    extra: bytes
    issuer_spki_sha256: bytes | None
    kind: IssuerKind | None


type StoredEntry = Cle1Record | tuple[EntryRecord, bytes]


@dataclass
class _Acc:
    digest: bytes
    certificate: bytes
    spki_sha256: bytes
    first_seen: int
    indices: set[int]
    edges: dict[bytes, IssuerKind] = field(default_factory=dict)


def issuer_order(
    entries: Iterable[StoredEntry],
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
) -> tuple[IssuerCertificate | PartitionedLeaf, ...]:
    """Order stored entries so each issuer certificate precedes the leaves it issued.

    `entries` is either `(index, leaf, extra)` records (`harvestio.Cle1Record`, including
    the tuples `iter_cle1_file` yields) or `(EntryRecord, extra)` pairs. `EntryRecord`
    keeps the leaf and not the chain, so the pair carries the same `extra_data` the
    record was built from. The iterable is read once.

    The result is issuer certificates, then leaves. A certificate whose SPKI another
    certificate names as its issuer comes first, for a signed edge and for a
    chain-asserted one. Leaves are grouped by that same issuer order, and within a
    group by log index. A leaf with no issuer SPKI is last. `policy` is forwarded to
    `attribute_bytes`; what it declines stays `chain-asserted` or unattributed, and is
    not treated as signed.
    """
    certs: dict[bytes, _Acc] = {}
    leaves: list[tuple[int, PartitionedLeaf]] = []
    for seen, item in enumerate(entries):
        index, leaf, extra = _stored_entry(seen, item)
        attribution = attribute_bytes(leaf, extra, policy=policy)
        certificate, chain = _open_entry(leaf, extra)
        for position, der in enumerate(chain):
            parent = chain[position + 1] if position + 1 < len(chain) else None
            parent_spki = _spki(parent) if parent is not None else None
            if parent_spki is None:
                _note(certs, der, index, seen, None, None)
                continue
            link = next(
                (candidate for candidate in attribution.chain_links if candidate.index == position),
                None,
            )
            kind = (
                IssuerKind.SIGNED
                if link is not None and link.status is LinkStatus.VERIFIED
                else IssuerKind.CHAIN_ASSERTED
            )
            _note(certs, der, index, seen, parent_spki, kind)
        issuer, leaf_kind = _leaf_issuer(attribution)
        leaves.append(
            (
                seen,
                PartitionedLeaf(
                    index=index,
                    leaf=leaf,
                    extra=extra,
                    issuer_spki_sha256=issuer,
                    kind=leaf_kind,
                ),
            )
        )
        if certificate is not None and _is_ca(certificate):
            _note(certs, certificate, index, seen, issuer, leaf_kind)
    return _arrange(certs, leaves)


def _stored_entry(seen: int, item: StoredEntry) -> tuple[int, bytes, bytes]:
    """`(index, leaf, extra)` from either accepted shape. Anything else is a caller error."""
    if isinstance(item, tuple) and len(item) == 2 and isinstance(item[0], EntryRecord):
        record, extra = item
        if isinstance(extra, bytes):
            return record.index, record.leaf, extra
    if (
        isinstance(item, tuple)
        and len(item) == 3
        and isinstance(item[0], int)
        and not isinstance(item[0], bool)
        and isinstance(item[1], bytes)
        and isinstance(item[2], bytes)
    ):
        return item
    raise TypeError(
        f"entries[{seen}] must be (index, leaf, extra) or (EntryRecord, extra), "
        f"not {type(item).__name__}"
    )


def _open_entry(leaf: bytes, extra: bytes) -> tuple[bytes | None, tuple[bytes, ...]]:
    """The logged certificate and the chain, or nothing when the entry cannot be framed.

    `attribute_bytes` has already classified a failure. A second parse that fails the same
    way contributes no issuer certificate and does not raise.
    """
    try:
        parsed = ctentry.MerkleTreeLeaf.parse(leaf)
        stored = ctentry.parse_extra_data(parsed, extra)
    except CtspyError:
        return None, ()
    certificate = stored.certificate if isinstance(stored.certificate, bytes) else None
    raw_chain = stored.chain
    if not isinstance(raw_chain, tuple | list):
        return certificate, ()
    return certificate, tuple(part for part in raw_chain if isinstance(part, bytes))


def _leaf_issuer(attribution: Attribution) -> tuple[bytes | None, IssuerKind | None]:
    """The partition key. Signed only when the verdict is `ATTRIBUTED`."""
    issuer = attribution.issuer_spki_sha256
    if attribution.verdict is Verdict.ATTRIBUTED and issuer is not None and len(issuer) == 32:
        return issuer, IssuerKind.SIGNED
    claimed = attribution.claimed_issuer
    if claimed is not None and len(claimed) == 32:
        return claimed, IssuerKind.CHAIN_ASSERTED
    return None, None


def _note(
    certs: dict[bytes, _Acc],
    der: bytes,
    index: int,
    seen: int,
    issuer_spki: bytes | None,
    kind: IssuerKind | None,
) -> None:
    spki = _spki(der)
    if spki is None:
        return
    digest = hashlib.sha256(der).digest()
    acc = certs.get(digest)
    if acc is None:
        acc = _Acc(
            digest=digest,
            certificate=der,
            spki_sha256=spki,
            first_seen=seen,
            indices={index},
        )
        certs[digest] = acc
    else:
        acc.indices.add(index)
    if issuer_spki is None or kind is None:
        return
    current = acc.edges.get(issuer_spki)
    if current is None or (current is IssuerKind.CHAIN_ASSERTED and kind is IssuerKind.SIGNED):
        acc.edges[issuer_spki] = kind


def _arrange(
    certs: dict[bytes, _Acc],
    leaves: list[tuple[int, PartitionedLeaf]],
) -> tuple[IssuerCertificate | PartitionedLeaf, ...]:
    ordered = _topo(certs)
    items: list[IssuerCertificate | PartitionedLeaf] = []
    seen_spki: list[bytes] = []
    known: set[bytes] = set()
    for acc in ordered:
        issuer_spki, kind = _primary(acc.spki_sha256, acc.edges)
        items.append(
            IssuerCertificate(
                certificate=acc.certificate,
                spki_sha256=acc.spki_sha256,
                issuer_spki_sha256=issuer_spki,
                kind=kind,
                indices=tuple(sorted(acc.indices)),
            )
        )
        if acc.spki_sha256 not in known:
            known.add(acc.spki_sha256)
            seen_spki.append(acc.spki_sha256)
    groups: dict[bytes | None, list[tuple[int, int, PartitionedLeaf]]] = {}
    for seen, leaf in leaves:
        groups.setdefault(leaf.issuer_spki_sha256, []).append((leaf.index, seen, leaf))

    def emit(spki: bytes | None) -> None:
        rows = groups.get(spki)
        if not rows:
            return
        rows.sort(key=lambda row: (row[0], row[1]))
        for _, _, leaf in rows:
            items.append(leaf)

    for spki in seen_spki:
        emit(spki)
    rest = [spki for spki in groups if spki is not None and spki not in known]
    rest.sort(key=lambda spki: min(row[1] for row in groups[spki]))
    for spki in rest:
        emit(spki)
    emit(None)
    return tuple(items)


def _topo(certs: dict[bytes, _Acc]) -> list[_Acc]:
    """Parents before children. A cycle keeps every certificate and does not loop."""
    if not certs:
        return []
    by_spki: dict[bytes, list[_Acc]] = {}
    for acc in certs.values():
        by_spki.setdefault(acc.spki_sha256, []).append(acc)
    deps: dict[bytes, set[bytes]] = {digest: set() for digest in certs}
    dependents: dict[bytes, set[bytes]] = {digest: set() for digest in certs}
    for acc in certs.values():
        for parent_spki in acc.edges:
            if parent_spki == acc.spki_sha256:
                continue
            for parent in by_spki.get(parent_spki, ()):
                if parent.digest == acc.digest:
                    continue
                deps[acc.digest].add(parent.digest)
                dependents[parent.digest].add(acc.digest)
    ready = [digest for digest, need in deps.items() if not need]
    seen: set[bytes] = set()
    ordered: list[_Acc] = []
    while ready:
        ready.sort(key=lambda digest: _acc_key(certs[digest]))
        digest = ready.pop(0)
        if digest in seen:
            continue
        seen.add(digest)
        ordered.append(certs[digest])
        for child in dependents[digest]:
            deps[child].discard(digest)
            if not deps[child] and child not in seen:
                ready.append(child)
    if len(ordered) != len(certs):
        rest = [certs[digest] for digest in certs if digest not in seen]
        rest.sort(key=_acc_key)
        ordered.extend(rest)
    return ordered


def _acc_key(acc: _Acc) -> tuple[int, int, bytes]:
    return (min(acc.indices), acc.first_seen, acc.digest)


def _primary(spki: bytes, edges: dict[bytes, IssuerKind]) -> tuple[bytes | None, IssuerKind | None]:
    """The edge this certificate shows: a signed issuer, otherwise the lesser SPKI.

    A self-signature is the edge only when the certificate names no other issuer. Every
    edge still participates in the order, including one this choice does not display.
    """
    if not edges:
        return None, None
    pool = {key: kind for key, kind in edges.items() if key != spki}
    if not pool:
        pool = edges
    key, kind = min(pool.items(), key=lambda item: (item[1] is not IssuerKind.SIGNED, item[0]))
    return key, kind


def _is_ca(der: bytes) -> bool:
    """True when the logged certificate is a CA or carries the precertificate-signing EKU."""
    if certificate_ca_flag(der) is True:
        return True
    return _psc(der)


def _psc(der: bytes) -> bool:
    parsed = _read(der)
    if parsed is None:
        return False
    extension = parsed.extension(_EXTENDED_KEY_USAGE)
    if extension is None:
        return False
    try:
        return PRECERT_SIGNING_EKU in parse_extended_key_usage(extension.value)
    except Asn1Error:
        return False


def _read(certificate: bytes) -> Certificate | None:
    """Strict DER, then lenient values, then BER. The same order `attribution` reads with."""
    for der, lenient in ((True, False), (True, True), (False, False)):
        try:
            return parse_certificate(certificate, der=der, lenient_values=lenient)
        except Asn1Error:
            continue
    return None


def _spki(certificate: bytes | None) -> bytes | None:
    if certificate is None:
        return None
    parsed = _read(certificate)
    if parsed is None:
        return None
    return hashlib.sha256(parsed.subject_public_key_info).digest()
