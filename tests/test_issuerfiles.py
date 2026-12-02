"""Stored issuer files are chain certificates beside a harvest, not a trust store.

The tree is under ``tmp_path``. Nothing here reads a data directory or the network.
"""

from __future__ import annotations

from pathlib import Path

from certledger.issuerfiles import summarize
from certledger.queryschema import forbidden_strings


def test_two_logs_count_der_files_and_skip_a_text_decoy(tmp_path: Path) -> None:
    entries = tmp_path / "entries"
    # Created out of slug order so a roster that keeps directory order fails this check.
    zeta = entries / "zeta" / "issuers"
    alpha = entries / "alpha" / "issuers"
    zeta.mkdir(parents=True)
    alpha.mkdir(parents=True)
    (alpha / f"{'a' * 64}.der").write_bytes(b"\x30")
    (alpha / f"{'b' * 64}.der").write_bytes(b"\x30")
    (alpha / "note.txt").write_text("decoy", encoding="utf-8")
    (zeta / f"{'c' * 64}.der").write_bytes(b"\x30")

    document = summarize(entries)

    assert document["schema"] == "certledger.ca-roster/1"
    assert document["may_claim_absent"] is False
    assert document["limits"] == ["stored prefix only", "single path"]
    assert document["issuer_files"] == 3
    assert document["logs"] == [
        {"slug": "alpha", "issuer_files": 2},
        {"slug": "zeta", "issuer_files": 1},
    ]
    assert forbidden_strings(document) == []


def test_a_missing_path_returns_zeros(tmp_path: Path) -> None:
    missing = summarize(tmp_path / "missing")
    assert missing["issuer_files"] == 0
    assert missing["logs"] == []
    assert missing["may_claim_absent"] is False

    unset = summarize(None)
    assert unset["issuer_files"] == 0
    assert unset["logs"] == []
    assert unset["may_claim_absent"] is False
