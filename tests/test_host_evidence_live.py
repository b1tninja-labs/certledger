"""`cl.host-evidence-live`: the artifact over a store a real walk populated, in three conditions.

The store is filled by `LogWalk` over the committed Nimbus2027 prefix (production leaves, a head signed by a
throwaway key), so the answer is exercised against what `cl.walk-budget` actually produces. RFC9162§5.6¶7-9: a
short or empty answer is a cap or skew, never the end of the tree, so an unread range is *unfetched*, and an
empty hit list over it is never absence (trust model I5). RFC6962§3.2¶8: only a precert leaf signs
`issuer_key_hash`; an x509 entry's issuer comes from unsigned `extra_data` (RFC6962§4.6).
"""

from __future__ import annotations

import pathlib
from typing import Any

from test_walk import ENTRIES, ORIGIN, ReplayFetcher, accepted_head, leaves_of

from certledger import EntryStore, LogWalk
from certledger.hostevidence import evidence
from certledger.names import NameIndex
from certledger.walk import WalkReport

SIGNED_HOST = "12.30.07.2025.geomys_tuscolo2027h1.flowers-to-the-world.com"  # index 3, precert leaf
CHAIN_HOST = "01.26.07.2025.sectigo_elephant2027h2.flowers-to-the-world.com"  # index 80, x509 leaf
GAP_HOST = "15.14.07.2025.sectigo_elephant2027h2.flowers-to-the-world.com"  # index 40
ABSENT = "never-logged.example"


def walked(
    tmp_path: pathlib.Path, **fetch: Any
) -> tuple[EntryStore, dict[bytes, WalkReport], WalkReport]:
    head, log_id = accepted_head(tmp_path, leaves_of(96))
    store = EntryStore()
    report = LogWalk(
        origin=ORIGIN,
        log_id=log_id,
        fetcher=ReplayFetcher(ENTRIES, answer=32, **fetch),
        store=store,
        head=head,
    ).run()
    return store, {log_id: report}, report


def row(host: str, store: EntryStore, walks: dict[bytes, WalkReport]) -> dict[str, Any]:
    return evidence(host, NameIndex(store), store, walks).row


def test_a_walked_store_answers_a_named_host_with_a_coverage_state_other_than_not_walked(
    tmp_path: pathlib.Path,
) -> None:
    store, walks, report = walked(tmp_path)
    assert report.complete
    assert report.may_claim_absent(0), "the walk layer itself would allow absence"

    hit = row(SIGNED_HOST, store, walks)
    assert hit["coverage"]["state"] == "complete-single-path"
    assert hit["grade"] == "observed"
    assert hit["answer"]["exact"]["certificate_count"] == 1
    assert hit["answer"]["exact"]["issuers"] == [
        {
            "issuer_key_hash": store.get(report.log_id, 3).issuer.hex(),  # type: ignore[union-attr]
            "authenticated": True,
            "certificates": 1,
        }
    ]
    # The stricter rule (coverage.py, I5): one path class never supports absence, whatever the root says.
    assert hit["coverage"]["may_claim_absent"] is False
    assert hit["coverage"]["logs"] == [
        {
            "log_id": report.log_id.hex(),
            "walked": True,
            "complete": True,
            "tree_size": 96,
            "entries_held": 96,
            "unfetched_ranges": [],
        }
    ]

    chain = row(CHAIN_HOST, store, walks)["answer"]["exact"]["issuers"]
    assert len(chain) == 1
    assert chain[0]["authenticated"] is False
    assert "issuer_key_hash" not in chain[0]
    assert len(chain[0]["chain_asserted_issuer_spki_sha256"]) == 64

    miss = row(ABSENT, store, walks)
    assert miss["grade"] == "none-seen-single-path"
    assert miss["coverage"]["state"] == "complete-single-path"
    assert miss["coverage"]["may_claim_absent"] is False
    assert miss["answer"]["exact"]["certificate_count"] == 0


def test_a_partial_walk_names_its_gaps_and_an_empty_answer_is_not_absence(
    tmp_path: pathlib.Path,
) -> None:
    store, walks, report = walked(tmp_path, fail_at=(32,))
    assert not report.complete

    gap = row(GAP_HOST, store, walks)  # logged at index 40, inside the unread range
    assert gap["answer"]["exact"]["certificate_count"] == 0
    assert gap["grade"] == "none-seen-partial"
    assert gap["coverage"]["state"] == "partial"
    assert gap["coverage"]["may_claim_absent"] is False
    only = gap["coverage"]["logs"][0]
    assert (only["complete"], only["entries_held"], only["unfetched_ranges"]) == (
        False,
        64,
        [[32, 64]],
    )

    held = row(SIGNED_HOST, store, walks)
    assert held["grade"] == "observed"
    assert held["coverage"]["state"] == "partial"
    assert held["coverage"]["may_claim_absent"] is False
    assert held["answer"]["exact"]["issuers"][0]["authenticated"] is True


def test_a_walk_resumed_past_the_start_still_names_the_unread_prefix(
    tmp_path: pathlib.Path,
) -> None:
    """`LogWalk.run(start=32)` records no gap for [0,32): the artifact must still not call that read."""
    head, log_id = accepted_head(tmp_path, leaves_of(96))
    store = EntryStore()
    report = LogWalk(
        origin=ORIGIN, log_id=log_id, fetcher=ReplayFetcher(ENTRIES), store=store, head=head
    ).run(start=32)
    assert report.gaps == ()
    assert not report.complete
    answer = row(SIGNED_HOST, store, {log_id: report})
    assert answer["grade"] == "none-seen-partial"
    only = answer["coverage"]["logs"][0]
    assert only["unfetched_ranges"] == [[0, 32]]
    assert only["entries_held"] == 64


def test_no_walk_over_a_populated_store_is_observed_unwalked_and_never_absent(
    tmp_path: pathlib.Path,
) -> None:
    store, _walks, report = walked(tmp_path)
    hit = row(SIGNED_HOST, store, {})
    assert hit["grade"] == "observed-unwalked"
    assert hit["coverage"]["state"] == "not-walked"
    assert hit["coverage"]["may_claim_absent"] is False
    assert hit["coverage"]["logs"] == [
        {"log_id": report.log_id.hex(), "walked": False, "complete": False}
    ]
    assert hit["answer"]["exact"]["issuers"][0]["authenticated"] is True
    miss = row(ABSENT, store, {})
    assert miss["grade"] == "not-walked"
    assert miss["coverage"]["state"] == "not-walked"
    assert miss["coverage"]["may_claim_absent"] is False
    empty = row(ABSENT, EntryStore(), {})
    assert empty["grade"] == "not-walked"
    assert empty["coverage"]["logs"] == []


def test_refusal_boundaries_of_a_queried_host() -> None:
    from certledger.hostevidence import normalise_host
    from certledger.names import MAX_NAME_OCTETS

    assert normalise_host("a\x1f.example")[0] is None
    assert normalise_host("a\x20.example")[1] != "control character"
    label = "a" * 63
    fits = ".".join([label, label, label, "a" * (MAX_NAME_OCTETS - 3 * 64)])
    assert len(fits) == MAX_NAME_OCTETS
    assert normalise_host(fits) == (fits, None)
    assert normalise_host(fits + "a")[1] == f"longer than {MAX_NAME_OCTETS} octets"
    refused = row("a\x00b", EntryStore(), {})
    assert refused == {"host": "a\x00b", "refused": "control character"}
