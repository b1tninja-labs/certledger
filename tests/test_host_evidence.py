"""`cl.host-evidence`: an empty answer is never read as absence, and the artifact is byte-stable."""

from __future__ import annotations

import json
from typing import Any

import pytest
from _support import a_receipt
from test_entries import CORPUS, record_from
from test_names import certificate, san

from certledger import EntryStore
from certledger.entries import EntryRecord
from certledger.hostevidence import SCHEMA, document, evidence, normalise_host, render
from certledger.names import NameIndex
from certledger.walk import WalkReport


def hosts_document(*rows: dict[str, Any], rejected: list[Any] | None = None) -> dict[str, Any]:
    return {"schema": "pkgtrust.hosts/1", "hosts": list(rows), "rejected": rejected or []}


def store_with(*sans: bytes) -> EntryStore:
    from test_entries import _x509_leaf

    store = EntryStore()
    for index, value in enumerate(sans):
        store.add(
            EntryRecord.from_bytes(
                log_id=b"\x07" * 32,
                index=index,
                leaf_input=_x509_leaf(certificate(san_value=value)),
                extra_data=(0).to_bytes(3, "big"),
                receipt=a_receipt(),
            )
        )
    return store


def a_report(*, complete: bool, size: int) -> WalkReport:
    return WalkReport(
        log_id=b"\x07" * 32,
        origin="https://log.example",
        tree_size=size,
        entries=size if complete else 0,
        requests=1,
        response_bytes=0,
        page_cap=None,
        gaps=(),
        root_hash=b"\x01" * 32 if complete else None,
        head_root=b"\x01" * 32,
    )


def test_an_unwalked_store_answers_not_walked_never_absent() -> None:
    result = document(hosts_document({"host": "deb.example.org"}), EntryStore(), {})
    row = result["hosts"][0]
    assert row["grade"] == "not-walked"
    assert row["coverage"]["state"] == "not-walked"
    assert row["coverage"]["may_claim_absent"] is False
    assert result["schema"] == SCHEMA


def test_incomplete_walk_cannot_support_absence() -> None:
    store = store_with(san(b"other.example"))
    row = evidence(
        "a.example", NameIndex(store), store, {b"\x07" * 32: a_report(complete=False, size=5)}
    ).row
    assert row["grade"] == "none-seen-partial"
    assert row["coverage"]["may_claim_absent"] is False


def test_complete_single_path_walk_still_cannot_claim_absence() -> None:
    store = store_with(san(b"other.example"))
    row = evidence(
        "a.example", NameIndex(store), store, {b"\x07" * 32: a_report(complete=True, size=1)}
    ).row
    assert row["grade"] == "none-seen-single-path"
    assert row["coverage"]["may_claim_absent"] is False


def test_wildcard_parent_hit_is_labelled_as_wildcard() -> None:
    store = store_with(san(b"*.example.org"))
    row = evidence("a.example.org", NameIndex(store), store, {}).row
    assert row["answer"]["exact"]["certificate_count"] == 0
    assert row["answer"]["wildcard"]["certificate_count"] == 1
    assert row["query"]["wildcard_parents"] == ["*.example.org"]
    assert row["grade"] == "observed-unwalked"


def test_output_is_byte_identical_across_runs() -> None:
    store = store_with(san(b"a.example", b"b.example"), san(b"a.example"))
    inventory = hosts_document({"host": "b.example"}, {"host": "a.example"}, {"host": "z.example"})
    first = render(document(inventory, store, {}))
    second = render(
        document(
            json.loads(json.dumps(inventory)),
            store_with(san(b"a.example", b"b.example"), san(b"a.example")),
            {},
        )
    )
    assert first == second
    assert [row["host"] for row in json.loads(first)["hosts"]] == [
        "a.example",
        "b.example",
        "z.example",
    ]


def test_wrong_schema_is_refused() -> None:
    with pytest.raises(ValueError, match=r"pkgtrust.hosts/1"):
        document({"schema": "pkgtrust.hosts/2", "hosts": []}, EntryStore(), {})


def test_ip_literal_and_rejected_are_not_queried() -> None:
    result = document(
        hosts_document(
            {"host": "192.0.2.1", "ip_literal": True},
            {"host": "bad.example"},
            {"host": "ok.example"},
            rejected=[{"host": "bad.example"}],
        ),
        EntryStore(),
        {},
    )
    assert [row["host"] for row in result["hosts"]] == ["ok.example"]
    assert {(item["host"], item["reason"]) for item in result["skipped"]} == {
        ("192.0.2.1", "ip literal"),
        ("bad.example", "rejected by pkgtrust"),
    }


@pytest.mark.parametrize(
    ("host", "refused"),
    [
        ("a\x00b.example", True),
        ("x" * 300, True),
        ("a.example.", False),
        ("*.example", True),
        ("", True),
    ],
)
def test_hostile_host_strings_are_normalised_or_refused(host: str, refused: bool) -> None:
    name, reason = normalise_host(host)
    assert (name is None) is refused
    assert (reason is not None) is refused
    if not refused:
        assert name == "a.example"


def test_the_production_corpus_is_still_not_a_claim_about_any_host() -> None:
    store = EntryStore()
    for log in CORPUS["logs"]:
        log_id = bytes.fromhex(log["head"]["log_id"])
        for entry in log["entries"]:
            store.add(record_from(entry, log["origin"], log_id))
    row = evidence("no-such-host.invalid", NameIndex(store), store, {}).row
    assert row["grade"] == "not-walked"
    assert row["coverage"]["logs"], "the store holds entries, so coverage must list their logs"
    assert all(item["walked"] is False for item in row["coverage"]["logs"])


def test_issuer_rows_say_whether_the_log_signed_the_issuer() -> None:
    """`cl.host-evidence-issuer-label`: only a precert leaf signs `issuer_key_hash` (RFC6962§3.2¶8).

    An x509 entry's issuer is `chain[0]`'s SPKI hash from `extra_data`, unsigned (RFC 6962 section 4.6), and
    schema `/2` labels it so. The corpus holds both kinds.
    """
    assert SCHEMA == "certledger.host-evidence/2"
    store = EntryStore()
    for log in CORPUS["logs"]:
        log_id = bytes.fromhex(log["head"]["log_id"])
        for entry in log["entries"]:
            store.add(record_from(entry, log["origin"], log_id))
    index = NameIndex(store)
    seen: dict[str, bool] = {}
    for name in index.names():
        if name.startswith("*."):
            continue
        for row in evidence(name, index, store, {}).row["answer"]["exact"]["issuers"]:
            if "issuer_key_hash" in row:
                assert row["authenticated"] is True
                seen["signed"] = True
            elif "chain_asserted_issuer_spki_sha256" in row:
                assert row["authenticated"] is False
                seen["chain"] = True
            else:
                assert row["issuer_unknown"] is True
                assert row["authenticated"] is False
        if len(seen) == 2:
            break
    assert seen == {"signed": True, "chain": True}
