"""Heads journal: one immutable file per tree size, for both log kinds.

No network. The signatures are from a throwaway key, and the tiled checkpoint is
`ctspy.checkpoint.from_sth` plus a `grease.invalid` line the verifier must ignore.
What is pinned here is the discipline that is easy to "simplify" away: a later
head with the same tree size does not replace the first, a larger tree size is a
new file, and a second root is stored beside the first rather than over it.
"""

from __future__ import annotations

import base64
import importlib.util
import json
import sys
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from _support import ephemeral_log, sign_v1_head
from ctspy.checkpoint import from_sth
from ctspy.sth import SignedTreeHeadV1

TOOL = Path(__file__).resolve().parents[1] / "tools" / "heads_journal.py"
LIST: dict[str, Any] = {
    "source": "test",
    "sha256": "ab" * 32,
    "signature_verified": None,
    "key_fingerprint_der": None,
    "version": "0",
    "log_list_timestamp": None,
}


def _load() -> Any:
    spec = importlib.util.spec_from_file_location("heads_journal_tool", TOOL)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"could not load {TOOL}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


journal = _load()


def _spki(spki: bytes) -> str:
    return base64.b64encode(spki).decode("ascii")


def _log_id(log_id: bytes) -> str:
    return base64.b64encode(log_id).decode("ascii")


def _rfc6962_log(spki: bytes, log_id: bytes, root: bytes) -> dict[str, Any]:
    return {
        "operator": "DigiCert",
        "description": "DigiCert Sphinx2026h2",
        "slug": "digicert-sphinx2026h2",
        "log_id": _log_id(log_id),
        "key": _spki(spki),
        "kind": "rfc6962",
        "state": "usable",
        "log_type": None,
        "mmd": 86400,
        "url": "https://sphinx.example.test/2026h2",
        "monitoring_url": "",
        "submission_url": "",
        "seal": {"tree_size": 8, "sha256_root_hash": base64.b64encode(root).decode("ascii")},
    }


def _sth_bytes(head: SignedTreeHeadV1) -> bytes:
    wrapper = (
        bytes([head.hash_algorithm, head.signature_algorithm])
        + len(head.signature).to_bytes(2, "big")
        + head.signature
    )
    body = {
        "tree_size": head.tree_size,
        "timestamp": head.timestamp,
        "sha256_root_hash": base64.b64encode(head.root_hash).decode("ascii"),
        "tree_head_signature": base64.b64encode(wrapper).decode("ascii"),
    }
    return json.dumps(body).encode("ascii")


def _read_v1(raw: bytes, log: dict[str, Any], *, verify: bool = True) -> Any:
    return journal.read_rfc6962(
        raw,
        log,
        fetch_url="https://sphinx.example.test/2026h2/ct/v1/get-sth",
        encoding="identity",
        verify=verify,
        list_info=LIST,
    )


def test_same_tree_size_is_not_rewritten_when_the_timestamp_moves(tmp_path: Path) -> None:
    private, spki, log_id = ephemeral_log()
    root = bytes(range(32))
    log = _rfc6962_log(spki, log_id, root)
    first = sign_v1_head(private, 1_700_000_000_000, 10, root)
    later = sign_v1_head(private, 1_700_000_111_000, 10, root)

    opened = _read_v1(_sth_bytes(first), log)
    assert opened.signature_verified is True
    assert journal.place(tmp_path, opened).status == "wrote"
    kept = (tmp_path / "10.json").read_bytes()
    raw = (tmp_path / "10.raw").read_bytes()
    assert b"\r" not in kept
    record = json.loads(kept)
    assert record["keyed_by"] == "tree_size"
    assert record["tree_size"] == 10
    assert record["served_minus_seal"] == 2
    assert record["seal_root_matches"] is None
    sealed = sign_v1_head(private, 1_699_000_000_000, 8, root)
    journal.place(tmp_path, _read_v1(_sth_bytes(sealed), log))
    at_seal = json.loads((tmp_path / "8.json").read_bytes())
    assert at_seal["served_minus_seal"] == 0
    assert at_seal["seal_root_matches"] is True
    assert record["transport_is_trust"] is False
    assert record["signature_verified"] is True

    again = journal.place(tmp_path, _read_v1(_sth_bytes(later), log))
    assert again.status == "unchanged"
    assert again.kept_timestamp == first.timestamp
    assert (tmp_path / "10.json").read_bytes() == kept
    assert (tmp_path / "10.raw").read_bytes() == raw

    forged = _read_v1(_sth_bytes(replace(later, signature=b"\x00\x01")), log)
    assert forged.signature_verified is False
    assert journal.place(tmp_path, forged).status == "unchanged"
    assert json.loads((tmp_path / "10.json").read_bytes())["signature_verified"] is True


def test_a_larger_tree_size_is_a_new_file(tmp_path: Path) -> None:
    private, spki, log_id = ephemeral_log()
    root = bytes(range(32))
    log = _rfc6962_log(spki, log_id, root)
    first = sign_v1_head(private, 1_700_000_000_000, 10, root)
    grown = sign_v1_head(private, 1_700_000_222_000, 11, root)
    journal.place(tmp_path, _read_v1(_sth_bytes(first), log))
    placed = journal.place(tmp_path, _read_v1(_sth_bytes(grown), log))
    assert placed.status == "wrote"
    assert (tmp_path / "10.json").is_file()
    assert (tmp_path / "11.json").is_file()
    assert json.loads((tmp_path / "11.json").read_bytes())["tree_size"] == 11


def test_a_second_root_is_stored_beside_the_first(tmp_path: Path) -> None:
    private, spki, log_id = ephemeral_log()
    root = bytes(range(32))
    other = b"\x02" * 32
    log = _rfc6962_log(spki, log_id, root)
    first = sign_v1_head(private, 1_700_000_000_000, 10, root)
    forked = sign_v1_head(private, 1_700_000_333_000, 10, other)
    journal.place(tmp_path, _read_v1(_sth_bytes(first), log))
    kept = (tmp_path / "10.json").read_bytes()

    placed = journal.place(tmp_path, _read_v1(_sth_bytes(forked), log))
    assert placed.status == "equivocation"
    assert (tmp_path / "10.json").read_bytes() == kept
    siblings = sorted(tmp_path.glob("10.equivocation.*.json"))
    assert len(siblings) == 1
    body = json.loads(siblings[0].read_bytes())
    assert body["equivocation"] is True
    assert body["conflicts_with"] == "10.json"
    assert body["root_hash_hex"] == other.hex()
    assert (tmp_path / body["raw_file"]).read_bytes() == _sth_bytes(forked)

    again = journal.place(tmp_path, _read_v1(_sth_bytes(forked), log))
    assert again.status == "equivocation_kept"
    assert sorted(tmp_path.glob("10.equivocation.*.json")) == siblings


def test_skipping_verification_records_null_rather_than_a_pass(tmp_path: Path) -> None:
    private, spki, log_id = ephemeral_log()
    root = bytes(range(32))
    log = _rfc6962_log(spki, log_id, root)
    head = sign_v1_head(private, 1_700_000_000_000, 4, root)
    opened = _read_v1(_sth_bytes(head), log, verify=False)
    assert opened.signature_verified is None
    journal.place(tmp_path, opened)
    assert json.loads((tmp_path / "4.json").read_bytes())["signature_verified"] is None


def test_a_tiled_checkpoint_verifies_and_ignores_grease(tmp_path: Path) -> None:
    private, spki, log_id = ephemeral_log()
    root = b"\x11" * 32
    head = sign_v1_head(private, 1_700_000_000_000, 100, root)
    origin = "gouda.example.test/2026h1"
    raw = from_sth(head, origin, log_id) + "\u2014 grease.invalid AAAAAAAA\n".encode()
    log = {
        "operator": "IPng Networks",
        "description": "IPng Networks Gouda2026h1",
        "slug": "ipng-networks-gouda2026h1",
        "log_id": _log_id(log_id),
        "key": _spki(spki),
        "kind": "tiled",
        "state": "rejected",
        "log_type": None,
        "mmd": 60,
        "url": "",
        "monitoring_url": "https://gouda2026h1.mon.example.test",
        "submission_url": "https://gouda.example.test/2026h1",
        "seal": None,
    }
    opened = journal.read_tiled(
        raw,
        log,
        fetch_url="https://gouda2026h1.mon.example.test/checkpoint",
        encoding="identity",
        verify=True,
        list_info=LIST,
    )
    assert opened.signature_verified is True
    assert opened.tree_size == 100
    assert opened.origin == origin
    assert opened.timestamp == head.timestamp
    assert journal.place(tmp_path, opened).status == "wrote"
    assert (tmp_path / "100.raw").read_bytes() == raw

    skipped = journal.read_tiled(
        raw,
        log,
        fetch_url="https://gouda2026h1.mon.example.test/checkpoint",
        encoding="identity",
        verify=False,
        list_info=LIST,
    )
    assert skipped.signature_verified is None
    assert skipped.timestamp == head.timestamp
    assert skipped.tree_size == 100


def test_the_fleet_covers_both_arrays_and_only_matches_a_tip() -> None:
    document = {
        "operators": [
            {
                "name": "Sectigo",
                "logs": [
                    {
                        "description": "Sectigo Sabre2026h2",
                        "log_id": "sabre",
                        "key": "k",
                        "url": "https://sabre.example/",
                        "state": {"readonly": {"timestamp": "2025-09-18T17:20:00Z"}},
                    }
                ],
                "tiled_logs": [
                    {
                        "description": "IPng Networks Gouda2026h1",
                        "log_id": "gouda",
                        "key": "k",
                        "submission_url": "https://gouda.example/log/",
                        "monitoring_url": "https://gouda.example/mon/",
                        "log_type": "test",
                        "state": {"rejected": {"timestamp": "2026-07-09T13:40:00Z"}},
                    }
                ],
            }
        ]
    }
    logs = journal.fleet_from_document(document)
    assert [log["kind"] for log in logs] == ["rfc6962", "tiled"]
    assert logs[1]["log_type"] == "test"
    assert journal.fetch_target(logs[0]).endswith("/ct/v1/get-sth")
    assert journal.fetch_target(logs[1]).endswith("/checkpoint")
    chosen = journal.select_logs(logs, ["Sabre2026h2", "Gouda2026h1"])
    assert [log["kind"] for log in chosen] == ["rfc6962", "tiled"]
    with pytest.raises(SystemExit, match="NotALog"):
        journal.select_logs(logs, ["NotALog"])


def test_two_logs_with_one_description_do_not_share_a_directory() -> None:
    document = {
        "operators": [
            {
                "name": "DigiCert",
                "logs": [
                    {
                        "description": "DigiCert Twin",
                        "log_id": "one",
                        "key": "k",
                        "url": "https://one.example/",
                    },
                    {
                        "description": "DigiCert Twin",
                        "log_id": "two",
                        "key": "k",
                        "url": "https://two.example/",
                    },
                ],
                "tiled_logs": [],
            }
        ]
    }
    logs = journal.fleet_from_document(document)
    assert logs[0]["slug"] != logs[1]["slug"]
    assert logs[0]["slug"].startswith("digicert-twin-")
