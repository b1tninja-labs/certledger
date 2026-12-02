"""Forest of CAs from a stored `certledger.ca-catalog/1` document.

One subject public key is one node. An issuer edge whose SPKI is also a node
is a parent edge, and its `kind` stays `signed` or `chain-asserted`. A node
with no such edge is a root of the forest: a CA whose issuer was not in the
stored chains. That is not a trust anchor. A parent SPKI that is not a
catalogued CA stays on the child as `parent_outside`. A cycle is marked on the
node and the walk stops.

This module does not check a signature. `may_claim_absent` is false. The tree
is the stored chains only.
"""

from __future__ import annotations

import base64
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

SCHEMA = "certledger.ca-tree/1"
_CATALOG_SCHEMA = "certledger.ca-catalog/1"
_KINDS = frozenset({"signed", "chain-asserted"})
_HEX64 = re.compile(r"[0-9a-f]{64}")

LIMITS = (
    "the tree is the stored chains only",
    "a root here is a CA whose issuer was not in the stored chains",
    "a parent outside this tree was named by a chain and this store does not hold that CA "
    "as a catalogued certificate",
    "this page does not check a signature",
    "a cycle is reported on the node and the walk stops",
)
ROOT_LIST_LIMIT = (
    "a log may name the roots it accepts; one log is not enough; a certificate is "
    "corroborated when two or more captured get-roots lists include it; the lists are unsigned"
)

__all__ = ["LIMITS", "ROOT_LIST_LIMIT", "SCHEMA", "certificate_der", "tree_from_catalog"]


def certificate_der(document: object, sha256: str) -> bytes | None:
    """The catalogued certificate bytes for `sha256`, or None.

    `sha256` is 64 lowercase hex characters. The bytes are `der_b64` on the
    matching catalog row. A row without that field, or a value that is not
    base64, is None.
    """
    if not isinstance(sha256, str) or _HEX64.fullmatch(sha256) is None:
        return None
    if not isinstance(document, Mapping):
        return None
    rows = document.get("cas")
    if not isinstance(rows, list):
        return None
    for row in rows:
        if not isinstance(row, Mapping) or row.get("sha256") != sha256:
            continue
        encoded = row.get("der_b64")
        if not isinstance(encoded, str) or encoded == "":
            return None
        try:
            return base64.b64decode(encoded, validate=True)
        except ValueError:
            return None
    return None


@dataclass
class _Acc:
    certificates: set[str] = field(default_factory=set)
    issuers: set[tuple[str, str]] = field(default_factory=set)


def tree_from_catalog(
    document: object, *, root_logs: Mapping[str, int] | None = None
) -> dict[str, Any]:
    """`certledger.ca-tree/1` for a catalog document.

    A missing document or any schema other than `certledger.ca-catalog/1`
    yields grade `unbuilt` and no roots. Edges are taken from `issuers` rows
    already on the catalog. None are added.

    `root_logs` maps a chain-ending certificate SHA-256 to how many captured
    get-roots lists include it. Those counts are marked on the node. `None`
    means the lists were not compared.
    """
    if not isinstance(document, Mapping) or document.get("schema") != _CATALOG_SCHEMA:
        return _document("unbuilt", [])
    cas = document.get("cas")
    if not isinstance(cas, list):
        return _document("unbuilt", [])
    accs: dict[str, _Acc] = {}
    for row in cas:
        _take(row, accs)
    children: dict[str, list[tuple[str, str]]] = {spki: [] for spki in accs}
    outside: dict[str, list[tuple[str, str]]] = {spki: [] for spki in accs}
    for spki, acc in accs.items():
        for parent, kind in acc.issuers:
            if parent in accs:
                children[parent].append((kind, spki))
            else:
                outside[spki].append((parent, kind))
    for spki in accs:
        children[spki].sort(key=lambda item: (item[1], item[0]))
        outside[spki].sort()
    held: set[str] = set()
    for edges in children.values():
        for _kind, child in edges:
            held.add(child)
    expanded: set[str] = set()

    compared: dict[str, int] = {}

    def _view(spki: str, *, cycle: bool, nested: list[dict[str, Any]]) -> dict[str, Any]:
        parents = [{"spki_sha256": parent, "kind": kind} for parent, kind in outside[spki]]
        certificates = sorted(accs[spki].certificates)
        view: dict[str, Any] = {
            "spki_sha256": spki,
            "certificates": certificates,
            "parent_outside": bool(parents),
            "outside_parents": parents,
            "cycle": cycle,
            "children": nested,
        }
        if root_logs is not None:
            named: list[dict[str, Any]] = [
                {"sha256": sha, "logs": int(root_logs[sha])}
                for sha in certificates
                if sha in root_logs and isinstance(root_logs[sha], int)
            ]
            if named:
                view["root_logs"] = named
                compared.update({item["sha256"]: item["logs"] for item in named})
        return view

    def _expand(spki: str, stack: list[str]) -> dict[str, Any]:
        if spki in stack:
            return _view(spki, cycle=True, nested=[])
        stack.append(spki)
        expanded.add(spki)
        nested: list[dict[str, Any]] = []
        for kind, child in children[spki]:
            nested.append({"kind": kind, "node": _expand(child, stack)})
        stack.pop()
        return _view(spki, cycle=False, nested=nested)

    forest: list[dict[str, Any]] = []
    for spki in sorted(spki for spki in accs if spki not in held):
        forest.append(_expand(spki, []))
    pending = sorted(set(accs) - expanded)
    spins = 0
    while pending and spins <= len(accs):
        spins += 1
        entered = _expand(pending[0], [])
        entered["cycle"] = True
        forest.append(entered)
        pending = sorted(set(accs) - expanded)
    return _document("built", forest, root_logs=None if root_logs is None else compared)


def _take(row: object, accs: dict[str, _Acc]) -> None:
    if not isinstance(row, Mapping):
        return
    spki = row.get("spki_sha256")
    if not isinstance(spki, str) or _HEX64.fullmatch(spki) is None:
        return
    acc = accs.get(spki)
    if acc is None:
        acc = _Acc()
        accs[spki] = acc
    sha = row.get("sha256")
    if isinstance(sha, str) and _HEX64.fullmatch(sha) is not None:
        acc.certificates.add(sha)
    issuers = row.get("issuers")
    if not isinstance(issuers, list):
        return
    for item in issuers:
        if not isinstance(item, Mapping):
            continue
        parent = item.get("spki_sha256")
        kind = item.get("kind")
        if not isinstance(parent, str) or _HEX64.fullmatch(parent) is None:
            continue
        if not isinstance(kind, str) or kind not in _KINDS:
            continue
        acc.issuers.add((parent, kind))


def _document(
    grade: str,
    roots: list[dict[str, Any]],
    *,
    root_logs: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    limits = list(LIMITS)
    document: dict[str, Any] = {
        "schema": SCHEMA,
        "grade": grade,
        "may_claim_absent": False,
        "limits": limits,
        "roots": roots,
    }
    if root_logs is not None:
        limits.append(ROOT_LIST_LIMIT)
        document["root_lists"] = {
            "independent_logs": 2,
            "chain_ends": len(root_logs),
            "corroborated": sum(1 for count in root_logs.values() if count >= 2),
            "one_log": sum(1 for count in root_logs.values() if count == 1),
            "no_list": sum(1 for count in root_logs.values() if count == 0),
        }
    return document
