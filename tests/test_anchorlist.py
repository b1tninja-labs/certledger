"""The accepted-root URLs follow the log list, without treating a URL as trust."""

from __future__ import annotations

from certledger.anchorlist import anchor_targets


def test_an_rfc6962_log_is_asked_for_both_endpoints_at_its_url() -> None:
    targets = anchor_targets(
        {"kind": "rfc6962", "url": "https://ct.example/argon2026h2/", "submission_url": ""}
    )
    assert targets == (
        ("get-roots", "https://ct.example/argon2026h2/ct/v1/get-roots"),
        ("get-anchors", "https://ct.example/argon2026h2/ct/v2/get-anchors"),
    )


def test_a_tiled_log_asks_the_submission_api_and_the_monitoring_host() -> None:
    targets = anchor_targets(
        {
            "kind": "tiled",
            "url": "",
            "submission_url": "https://log.example/",
            "monitoring_url": "https://storage.example/log/",
        }
    )
    assert targets == (
        ("get-roots", "https://log.example/ct/v1/get-roots"),
        ("get-anchors", "https://log.example/ct/v2/get-anchors"),
        ("get-anchors", "https://storage.example/log/ct/v2/get-anchors"),
    )


def test_a_monitoring_url_that_matches_the_submission_url_is_not_repeated() -> None:
    targets = anchor_targets(
        {
            "kind": "tiled",
            "submission_url": "https://log.example",
            "monitoring_url": "https://log.example/",
        }
    )
    assert [url for _endpoint, url in targets].count("https://log.example/ct/v2/get-anchors") == 1
