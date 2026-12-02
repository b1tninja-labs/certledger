"""`cl.issuer-harvest-order`: issuer certificates from stored chains, then the leaves they issued.

Entries are built in memory, the way `test_attribution` builds them. One test writes a few
of those records into a `tmp_path` shard. Nothing here reads `CERTLEDGER_DATA` or a multi-MB
harvest file, and nothing asks a log for an issuer.
"""

from __future__ import annotations

import ast
import inspect
import struct
from collections.abc import Iterable
from pathlib import Path
from typing import cast

import pytest
from _support import a_receipt
from conftest import make_ca, make_leaf
from test_attribution import (
    _der,
    _spki_sha256,
    make_intermediate,
    make_precert,
    precert_entry,
    x509_entry,
)

from certledger.entries import EntryRecord
from certledger.harvest import (
    IssuerCertificate,
    IssuerKind,
    PartitionedLeaf,
    StoredEntry,
    issuer_order,
)
from certledger.harvestio import iter_cle1_file

type Order = tuple[IssuerCertificate | PartitionedLeaf, ...]


def _certificates(order: Order) -> list[IssuerCertificate]:
    return [item for item in order if isinstance(item, IssuerCertificate)]


def _leaves(order: Order) -> list[PartitionedLeaf]:
    return [item for item in order if isinstance(item, PartitionedLeaf)]


def _issuer(order: Order, spki: bytes) -> IssuerCertificate:
    found = [item for item in _certificates(order) if item.spki_sha256 == spki]
    assert len(found) == 1
    return found[0]


def _at(order: Order, item: IssuerCertificate | PartitionedLeaf) -> int:
    for index, current in enumerate(order):
        if current == item:
            return index
    raise AssertionError(item)


def test_every_issuer_is_ordered_before_its_leaves() -> None:
    """Sub-CAs are read from the chains. Each one precedes the leaves it issued.

    The input is leaf-first: a sub-CA leaf, then a root leaf, then another sub-CA leaf.
    Neither sub-CA nor root is a logged entry of its own. Their certificates exist only
    in `extra_data`.
    """
    root_key, root = make_ca()
    sub_key, sub = make_intermediate(root_key, root, "sub-before-leaves")
    _, first = make_leaf(sub_key, sub, "one.example")
    _, direct = make_leaf(root_key, root, "root.example")
    _, second = make_leaf(sub_key, sub, "two.example")
    first_leaf, first_extra = x509_entry(_der(first), [_der(sub), _der(root)])
    direct_leaf, direct_extra = x509_entry(_der(direct), [_der(root)])
    second_leaf, second_extra = x509_entry(_der(second), [_der(sub), _der(root)])
    entries = [
        (7, first_leaf, first_extra),
        (3, direct_leaf, direct_extra),
        (9, second_leaf, second_extra),
    ]

    order = issuer_order(entries)

    certificates = _certificates(order)
    leaves = _leaves(order)
    assert [item.spki_sha256 for item in certificates] == [_spki_sha256(root), _spki_sha256(sub)]
    assert certificates[0].certificate == _der(root)
    assert certificates[1].certificate == _der(sub)
    assert certificates[0].kind is None
    assert certificates[0].issuer_spki_sha256 is None
    assert certificates[0].indices == (3, 7, 9)
    assert certificates[1].kind is IssuerKind.SIGNED
    assert certificates[1].issuer_spki_sha256 == _spki_sha256(root)
    assert certificates[1].indices == (7, 9)
    assert _spki_sha256(first) not in {item.spki_sha256 for item in certificates}
    assert [leaf.index for leaf in leaves] == [3, 7, 9]
    assert leaves[0].issuer_spki_sha256 == _spki_sha256(root)
    assert leaves[1].issuer_spki_sha256 == leaves[2].issuer_spki_sha256 == _spki_sha256(sub)
    assert leaves[1].leaf == first_leaf
    assert leaves[1].extra == first_extra
    assert all(leaf.kind is IssuerKind.SIGNED for leaf in leaves)
    last_certificate = max(
        index for index, item in enumerate(order) if isinstance(item, IssuerCertificate)
    )
    first_leaf_at = min(
        index for index, item in enumerate(order) if isinstance(item, PartitionedLeaf)
    )
    assert last_certificate < first_leaf_at
    for leaf in leaves:
        assert leaf.issuer_spki_sha256 is not None
        assert _at(order, _issuer(order, leaf.issuer_spki_sha256)) < _at(order, leaf)


def test_a_logged_ca_precedes_the_leaves_it_issued() -> None:
    """The CA's own logged entry is a leaf of its parent, and its certificate comes first."""
    root_key, root = make_ca()
    sub_key, sub = make_intermediate(root_key, root, "logged-sub")
    _, leaf = make_leaf(sub_key, sub, "issued.example")
    order = issuer_order(
        [
            (4, *x509_entry(_der(leaf), [_der(sub), _der(root)])),
            (1, *x509_entry(_der(sub), [_der(root)])),
        ]
    )

    root_certificate = _issuer(order, _spki_sha256(root))
    sub_certificate = _issuer(order, _spki_sha256(sub))
    leaves = {leaf.index: leaf for leaf in _leaves(order)}
    assert sub_certificate.certificate == _der(sub)
    assert sub_certificate.kind is IssuerKind.SIGNED
    assert sub_certificate.issuer_spki_sha256 == _spki_sha256(root)
    assert leaves[1].issuer_spki_sha256 == _spki_sha256(root)
    assert leaves[1].kind is IssuerKind.SIGNED
    assert leaves[4].issuer_spki_sha256 == _spki_sha256(sub)
    assert leaves[4].kind is IssuerKind.SIGNED
    assert _at(order, root_certificate) < _at(order, sub_certificate) < _at(order, leaves[1])
    assert _at(order, sub_certificate) < _at(order, leaves[4])


def test_signed_and_chain_asserted_labels_stay_distinct() -> None:
    """A proved leaf is signed. A chain that did not verify is chain-asserted, and still ordered.

    The weak sub-CA signed its leaf, so that leaf is signed, while the chain's claim that
    the root issued the weak sub-CA did not verify and stays chain-asserted.
    """
    root_key, root = make_ca()
    sub_key, sub = make_intermediate(root_key, root, "proved-sub")
    _, good = make_leaf(sub_key, sub, "good.example")
    signer_key, signer = make_ca()
    _, bad = make_leaf(signer_key, signer, "bad.example")
    _, impostor = make_ca()
    stranger_key, stranger = make_ca()
    weak_key, weak = make_intermediate(stranger_key, stranger, "asserted-sub")
    _, weak_leaf = make_leaf(weak_key, weak, "weak.example")

    order = issuer_order(
        [
            (1, *x509_entry(_der(good), [_der(sub), _der(root)])),
            (2, *x509_entry(_der(bad), [_der(impostor)])),
            (3, *x509_entry(_der(weak_leaf), [_der(weak), _der(root)])),
        ]
    )

    leaves = {leaf.index: leaf for leaf in _leaves(order)}
    assert leaves[1].kind is IssuerKind.SIGNED
    assert leaves[1].issuer_spki_sha256 == _spki_sha256(sub)
    assert leaves[2].kind is IssuerKind.CHAIN_ASSERTED
    assert leaves[2].issuer_spki_sha256 == _spki_sha256(impostor)
    assert leaves[3].kind is IssuerKind.SIGNED
    assert leaves[3].issuer_spki_sha256 == _spki_sha256(weak)
    weak_certificate = _issuer(order, _spki_sha256(weak))
    assert weak_certificate.kind is IssuerKind.CHAIN_ASSERTED
    assert weak_certificate.issuer_spki_sha256 == _spki_sha256(root)
    assert _issuer(order, _spki_sha256(sub)).kind is IssuerKind.SIGNED
    root_at = _at(order, _issuer(order, _spki_sha256(root)))
    assert root_at < _at(order, _issuer(order, _spki_sha256(sub))) < _at(order, leaves[1])
    assert root_at < _at(order, weak_certificate) < _at(order, leaves[3])
    assert _at(order, _issuer(order, _spki_sha256(impostor))) < _at(order, leaves[2])


def test_a_precert_is_partitioned_by_the_final_ca() -> None:
    """The precert's issuer is the CA that certified the PSC, labelled signed."""
    ca_key, ca = make_ca()
    psc_key, psc = make_intermediate(ca_key, ca, "psc", psc_eku=True)
    precert = make_precert(psc_key, psc)
    order = issuer_order([(0, *precert_entry(precert, _spki_sha256(ca), [_der(psc), _der(ca)]))])

    leaves = _leaves(order)
    assert len(leaves) == 1
    assert leaves[0].kind is IssuerKind.SIGNED
    assert leaves[0].issuer_spki_sha256 == _spki_sha256(ca)
    assert leaves[0].issuer_spki_sha256 != _spki_sha256(psc)
    ca_certificate = _issuer(order, _spki_sha256(ca))
    psc_certificate = _issuer(order, _spki_sha256(psc))
    assert psc_certificate.kind is IssuerKind.SIGNED
    assert psc_certificate.issuer_spki_sha256 == _spki_sha256(ca)
    assert _at(order, ca_certificate) < _at(order, psc_certificate) < _at(order, leaves[0])
    assert _at(order, ca_certificate) < _at(order, leaves[0])


def test_entry_records_plus_extra_bytes_match_raw_entries() -> None:
    root_key, root = make_ca()
    _, leaf = make_leaf(root_key, root, "record.example")
    leaf_input, extra = x509_entry(_der(leaf), [_der(root)])
    record = EntryRecord.from_bytes(
        log_id=b"\x11" * 32,
        index=6,
        leaf_input=leaf_input,
        extra_data=extra,
        receipt=a_receipt(),
    )

    assert issuer_order([(record, extra)]) == issuer_order([(6, leaf_input, extra)])


def test_a_cle1_shard_orders_like_the_records_it_holds(tmp_path: Path) -> None:
    root_key, root = make_ca()
    _, leaf = make_leaf(root_key, root, "shard.example")
    leaf_input, extra = x509_entry(_der(leaf), [_der(root)])
    raw = b"CLE1" + struct.pack(">QII", 4, len(leaf_input), len(extra)) + leaf_input + extra
    path = tmp_path / "shard-000000.cle1"
    path.write_bytes(raw)

    assert issuer_order(iter_cle1_file(path)) == issuer_order([(4, leaf_input, extra)])


def test_an_unreadable_entry_is_kept_without_an_issuer() -> None:
    root_key, root = make_ca()
    _, leaf = make_leaf(root_key, root, "kept.example")
    order = issuer_order(
        [
            (5, b"\x00\x01", b""),
            (2, *x509_entry(_der(leaf), [_der(root)])),
        ]
    )

    leaves = _leaves(order)
    assert [leaf.index for leaf in leaves] == [2, 5]
    assert leaves[0].kind is IssuerKind.SIGNED
    assert leaves[0].issuer_spki_sha256 == _spki_sha256(root)
    assert leaves[1].kind is None
    assert leaves[1].issuer_spki_sha256 is None
    assert leaves[1].leaf == b"\x00\x01"
    assert _at(order, _issuer(order, _spki_sha256(root))) < _at(order, leaves[0])
    assert issuer_order(()) == ()


def test_a_record_without_its_extra_bytes_is_refused() -> None:
    root_key, root = make_ca()
    _, leaf = make_leaf(root_key, root)
    leaf_input, extra = x509_entry(_der(leaf), [_der(root)])
    record = EntryRecord.from_bytes(
        log_id=b"\x22" * 32,
        index=0,
        leaf_input=leaf_input,
        extra_data=extra,
        receipt=a_receipt(),
    )
    with pytest.raises(TypeError):
        issuer_order(cast(Iterable[StoredEntry], [(record, extra, b"")]))


def test_the_order_is_computed_without_a_log_client() -> None:
    source = Path(inspect.getfile(issuer_order)).read_text(encoding="utf-8")
    tree = ast.parse(source)
    modules: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            modules.add(node.module)
    banned = {
        "socket",
        "ssl",
        "urllib",
        "http",
        "requests",
        "httpx",
        "ctspy.client",
        "certledger.walk",
        "certledger.v2walk",
        "certledger.transport",
    }
    assert modules.isdisjoint(banned)
