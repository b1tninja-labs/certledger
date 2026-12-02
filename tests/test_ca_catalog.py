"""`cl.ca-catalog`: a CA from a stored chain, and whether a signature proved its issuer.

The chain-asserted case is the one the row names. A sub-CA that appears only in `extra_data`, under an
issuer whose key did not verify it, is still catalogued, and the edge is chain-asserted. Trust model I2:
that edge proves nothing about who issued it. A link `attribution` verified is signed, including when the
subject certificate itself was only in `extra_data`.
"""

from __future__ import annotations

import copy
import hashlib
import json
import pathlib
from typing import Any

import pytest
import sigwire.verify
from conftest import make_ca, make_leaf
from cryptography import x509
from test_attribution import (
    _der,
    _spki_sha256,
    make_intermediate,
    make_precert,
    precert_entry,
    x509_entry,
)

from certledger.catalog import (
    MAX_DER_BYTES,
    SCHEMA,
    Catalog,
    counts,
    document,
    render,
    validate,
)

LOG_ID = bytes.fromhex("ab" * 32)
LOG = LOG_ID.hex()
URL = "https://ct.example.test/log/"
WRITTEN = "2026-11-16T12:00:00Z"
COMMAND = "python -m pytest tests/test_ca_catalog.py"


def _build(
    entries: list[tuple[int, bytes, bytes]],
    *,
    policy: sigwire.verify.Policy = sigwire.verify.DEFAULT,
    note: str | None = None,
) -> dict[str, Any]:
    catalog = Catalog()
    catalog.note_log(LOG_ID, URL)
    if note:
        catalog.note(note)
    for index, leaf, extra in entries:
        catalog.observe(LOG_ID, index, leaf, extra, policy=policy)
    return document(catalog, written_utc=WRITTEN, command=COMMAND, version="0.0.1")


def _row(doc: dict[str, Any], cert: x509.Certificate) -> dict[str, Any]:
    digest = hashlib.sha256(_der(cert)).hexdigest()
    found = [row for row in doc["cas"] if row["sha256"] == digest]
    assert len(found) == 1, digest
    row = found[0]
    assert isinstance(row, dict)
    return row


def _spki(cert: x509.Certificate) -> str:
    return _spki_sha256(cert).hex()


def test_a_sub_ca_seen_only_in_extra_data_is_catalogued_as_chain_asserted() -> None:
    """The chain says `root` issued `sub`. `root`'s key did not, so the edge is not signed."""
    _, root = make_ca()
    stranger_key, _stranger = make_ca()
    sub_key, sub = make_intermediate(stranger_key, _stranger, "sub-ca-only-in-extra-data")
    _, leaf = make_leaf(sub_key, sub)

    doc = _build([(4, *x509_entry(_der(leaf), [_der(sub), _der(root)]))])

    assert validate(doc) == []
    assert SCHEMA in doc["limits"][0] or any("trust model I2" in line for line in doc["limits"])
    row = _row(doc, sub)
    assert row["ca"] is True
    assert row["psc"] is False
    assert row["spki_sha256"] == _spki(sub)
    assert row["sightings"] == [{"index": 4, "log_id": LOG, "where": "chain"}]
    assert row["issuers"] == [
        {
            "kind": "chain-asserted",
            "showings": [{"index": 4, "log_id": LOG}],
            "spki_sha256": _spki(root),
        }
    ]
    assert hashlib.sha256(_der(leaf)).hexdigest() not in {item["sha256"] for item in doc["cas"]}
    root_row = _row(doc, root)
    assert root_row["issuers"] == []
    assert all(item["where"] == "chain" for item in root_row["sightings"])
    assert counts(doc) == {
        "cas": 2,
        "spkis": 2,
        "signed_edges": 0,
        "chain_asserted_edges": 1,
        "signed_showings": 0,
        "chain_asserted_showings": 1,
        "chain_only_cas": 2,
    }


def test_a_verified_chain_link_is_a_signed_edge_even_from_extra_data() -> None:
    root_key, root = make_ca()
    sub_key, sub = make_intermediate(root_key, root, "signed-sub")
    _, leaf = make_leaf(sub_key, sub)

    doc = _build([(1, *x509_entry(_der(leaf), [_der(sub), _der(root)]))])

    row = _row(doc, sub)
    assert row["sightings"] == [{"index": 1, "log_id": LOG, "where": "chain"}]
    assert row["issuers"] == [
        {
            "kind": "signed",
            "showings": [{"index": 1, "log_id": LOG}],
            "spki_sha256": _spki(root),
        }
    ]
    assert counts(doc)["signed_edges"] == 1
    assert counts(doc)["chain_asserted_edges"] == 0


def test_a_logged_ca_keeps_its_der_and_a_signed_issuer_edge() -> None:
    root_key, root = make_ca()
    _sub_key, sub = make_intermediate(root_key, root, "logged-sub")

    doc = _build(
        [(0, *x509_entry(_der(sub), [_der(root)]))],
        note="built from a fixture, not a log walk",
    )

    assert validate(doc) == []
    assert "built from a fixture, not a log walk" in doc["limits"]
    row = _row(doc, sub)
    assert {"index": 0, "log_id": LOG, "where": "entry"} in row["sightings"]
    assert row["issuers"][0]["kind"] == "signed"
    assert row["issuers"][0]["spki_sha256"] == _spki(root)
    assert row["der_bytes"] == len(_der(sub))
    assert "der_b64" in row
    text = render(doc)
    assert text.endswith("\n")
    assert text == render(json.loads(text))
    assert validate(json.loads(text)) == []


def test_a_precertificate_signing_certificate_is_flagged() -> None:
    ca_key, ca = make_ca()
    psc_key, psc = make_intermediate(ca_key, ca, "psc", psc_eku=True)
    _, leaf = make_leaf(psc_key, psc)

    doc = _build([(2, *x509_entry(_der(leaf), [_der(psc), _der(ca)]))])

    row = _row(doc, psc)
    assert row["ca"] is True
    assert row["psc"] is True
    assert row["issuers"] == [
        {
            "kind": "signed",
            "showings": [{"index": 2, "log_id": LOG}],
            "spki_sha256": _spki(ca),
        }
    ]
    assert validate(doc) == []


def test_a_precert_entry_catalogues_the_ca_in_its_chain() -> None:
    ca_key, ca = make_ca()
    precert = make_precert(ca_key, ca)

    doc = _build([(3, *precert_entry(precert, _spki_sha256(ca), [_der(ca)]))])

    assert [row["sha256"] for row in doc["cas"]] == [hashlib.sha256(_der(ca)).hexdigest()]
    assert _row(doc, ca)["sightings"] == [{"index": 3, "log_id": LOG, "where": "chain"}]
    assert _row(doc, ca)["issuers"] == []
    assert validate(doc) == []


def test_an_unreadable_entry_adds_no_ca_and_does_not_raise() -> None:
    doc = _build([(0, b"\x00\x01", b"")])
    assert doc["entries_read"] == 1
    assert doc["cas"] == []
    assert validate(doc) == []


def test_the_same_certificate_in_two_entries_is_one_row() -> None:
    root_key, root = make_ca()
    sub_key, sub = make_intermediate(root_key, root, "again")
    _, first = make_leaf(sub_key, sub)
    _, second = make_leaf(sub_key, sub)

    doc = _build(
        [
            (0, *x509_entry(_der(first), [_der(sub), _der(root)])),
            (8, *x509_entry(_der(second), [_der(sub), _der(root)])),
        ]
    )

    row = _row(doc, sub)
    assert [item["index"] for item in row["sightings"]] == [0, 8]
    assert [item["index"] for item in row["issuers"][0]["showings"]] == [0, 8]
    assert doc["entries_read"] == 2
    assert validate(doc) == []


def _good() -> dict[str, Any]:
    root_key, root = make_ca()
    _key, sub = make_intermediate(root_key, root, "base")
    return _build([(0, *x509_entry(_der(sub), [_der(root)]))])


def _issued(doc: dict[str, Any]) -> dict[str, Any]:
    """The CA row that has an issuer edge. The chain's root has none."""
    row = next(item for item in doc["cas"] if item["issuers"])
    assert isinstance(row, dict)
    return row


def _swap(doc: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    return {**doc, "cas": [row if item["sha256"] == row["sha256"] else item for item in doc["cas"]]}


def test_a_well_formed_catalog_is_the_base_the_hostile_cases_mutate() -> None:
    assert validate(_good()) == []


HOSTILE: list[tuple[str, Any, str]] = [
    ("not-object", lambda doc: ["no"] if doc is not None else [], "not an object"),
    (
        "wrong-schema",
        lambda doc: {**doc, "schema": "ca-catalog/1"},
        "not 'certledger.ca-catalog/1'",
    ),
    ("trusted-rides-along", lambda doc: {**doc, "trusted": True}, "unknown key 'trusted'"),
    ("bad-written", lambda doc: {**doc, "written_utc": "yesterday"}, "written_utc"),
    ("limits-dropped", lambda doc: {**doc, "limits": ["partial"]}, "canonical line"),
    ("no-command", lambda doc: {**doc, "tool": {**doc["tool"], "command": "  "}}, "tool.command"),
    ("log-twice", lambda doc: {**doc, "logs": doc["logs"] * 2}, "listed twice"),
    ("bool-count", lambda doc: {**doc, "entries_read": True}, "entries_read"),
    ("cas-not-a-list", lambda doc: {**doc, "cas": {}}, "cas is not a list"),
    (
        "ca-unknown-key",
        lambda doc: {**doc, "cas": [{**doc["cas"][0], "trusted": True}]},
        "unknown key 'trusted'",
    ),
    (
        "sha-mismatch",
        lambda doc: {**doc, "cas": [{**doc["cas"][0], "sha256": "ab" * 32}]},
        "does not match the DER",
    ),
    (
        "flag-flipped",
        lambda doc: {**doc, "cas": [{**doc["cas"][0], "ca": False, "psc": True}]},
        "flags",
    ),
    (
        "not-a-ca",
        lambda doc: {**doc, "cas": [{**doc["cas"][0], "ca": False, "psc": False}]},
        "neither",
    ),
    (
        "bad-kind",
        lambda doc: _swap(
            doc,
            {
                **_issued(doc),
                "issuers": [{**_issued(doc)["issuers"][0], "kind": "trusted"}],
            },
        ),
        "kind",
    ),
    (
        "bad-where",
        lambda doc: {
            **doc,
            "cas": [
                {
                    **doc["cas"][0],
                    "sightings": [{**doc["cas"][0]["sightings"][0], "where": "leaf"}],
                }
            ],
        },
        "where",
    ),
    (
        "bool-index",
        lambda doc: {
            **doc,
            "cas": [
                {
                    **doc["cas"][0],
                    "sightings": [{**doc["cas"][0]["sightings"][0], "index": True}],
                }
            ],
        },
        "index",
    ),
    (
        "der-omitted-while-small",
        lambda doc: {
            **doc,
            "cas": [{key: value for key, value in doc["cas"][0].items() if key != "der_b64"}],
        },
        "must be carried",
    ),
    (
        "der-over-cap-still-embedded",
        lambda doc: {**doc, "cas": [{**doc["cas"][0], "der_bytes": MAX_DER_BYTES + 1}]},
        "hashes only",
    ),
    (
        "edge-at-an-unseen-index",
        lambda doc: _swap(
            doc,
            {
                **_issued(doc),
                "issuers": [
                    {**_issued(doc)["issuers"][0], "showings": [{"log_id": LOG, "index": 99}]}
                ],
            },
        ),
        "was not seen",
    ),
    (
        "duplicate-certificate",
        lambda doc: {**doc, "cas": [doc["cas"][0], doc["cas"][0]]},
        "repeats certificate",
    ),
]


@pytest.mark.parametrize(("case", "build", "fragment"), HOSTILE, ids=[item[0] for item in HOSTILE])
def test_each_malformed_catalog_is_refused_without_raising(
    case: str, build: Any, fragment: str
) -> None:
    doc = build(copy.deepcopy(_good()))
    problems = validate(doc)
    assert any(fragment in problem for problem in problems), (case, problems)


def test_validate_accepts_a_certificate_carried_as_hashes_past_the_cap() -> None:
    doc = copy.deepcopy(_good())
    row = doc["cas"][0]
    row.pop("der_b64")
    row["der_bytes"] = MAX_DER_BYTES + 1
    assert validate(doc) == []


def test_the_example_in_the_schema_document_validates() -> None:
    text = (pathlib.Path(__file__).parent.parent / "docs" / "ca-catalog-1.md").read_text(
        encoding="utf-8"
    )
    example = text.split("```json\n", 1)[1].split("\n```", 1)[0]
    assert validate(json.loads(example)) == []
