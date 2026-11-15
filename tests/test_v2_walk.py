"""`cl.v2-walk`: a v2 walk against a synthetic RFC 9162 log, since no deployed log speaks v2.

The log here builds x509_entry_v2 leaves (RFC9162§4.7¶2), a tree with `ctspy.merkle`, and a signed v2 STH
whose log_id is a pinned test OID (RFC9162§4.4, §4.10). It answers `/ct/v2/get-entries` (RFC9162§5.6¶1)
with the latest STH beside the entries (RFC9162§5.6¶10).
"""

from __future__ import annotations

import base64
import hashlib
import json
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest
from _support import a_receipt, ephemeral_log, write_pins
from asn1core import encode_oid, parse_oid_string
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from ctspy import merkle
from ctspy.errors import VerificationError
from ctspy.sth import SignedTreeHeadV2, TreeHeadDataV2, parse_sth_transitem
from ctspy.transcript import Writer

from certledger.keys import KeyRing
from certledger.path import Exchange, FetchFailure
from certledger.transitem import (
    SIGNED_TREE_HEAD_V2,
    X509_ENTRY_V2,
    CertificateEntryV2,
    encode_transitem,
)
from certledger.v2walk import ErrorClass, LogWalkV2, classify_status
from certledger.walk import GapState, WalkBudget

ORIGIN = "https://v2log.test"
# Test arc under X.660 "example" 2.999, as in tests/test_key_pins.py; no real log uses it.
TEST_LOG_OID = "2.999.9162.6"
OTHER_LOG_OID = "2.999.9162.7"
LOG_OID = encode_oid(parse_oid_string(TEST_LOG_OID))
TIMESTAMP = 1_763_000_000_000


def _leaf(index: int) -> bytes:
    """An x509_entry_v2 TransItem over a TimestampedCertificateEntryDataV2 (RFC9162§4.7¶2)."""
    entry = CertificateEntryV2(
        timestamp=TIMESTAMP + index,
        issuer_key_hash=hashlib.sha256(b"synthetic issuer spki").digest(),
        tbs_certificate=b"\x30\x03\x02\x01" + bytes([index]),
    )
    return encode_transitem(X509_ENTRY_V2, entry.transcript())


def _v1_leaf(index: int) -> bytes:
    """A v1 MerkleTreeLeaf: v1(0), timestamped_entry(0), timestamp, x509_entry(0), cert, no extensions."""
    certificate = b"\x30\x03\x02\x01" + bytes([index])
    return (
        b"\x00\x00"
        + (TIMESTAMP + index).to_bytes(8, "big")
        + b"\x00\x00"
        + len(certificate).to_bytes(3, "big")
        + certificate
        + b"\x00\x00"
    )


def _sth(private: ec.EllipticCurvePrivateKey, log_id: bytes, leaves: list[bytes]) -> bytes:
    """A signed_tree_head_v2 TransItem; the signature covers tree_head only (RFC9162§4.10¶7)."""
    head = TreeHeadDataV2(
        timestamp=TIMESTAMP + 10_000, tree_size=len(leaves), root_hash=merkle.tree_hash(leaves)
    )
    signature = private.sign(head.transcript(), ec.ECDSA(hashes.SHA256()))
    return (
        Writer()
        .uint16(SIGNED_TREE_HEAD_V2)
        .opaque(log_id, length_bytes=1, minimum=2, maximum=127)
        .raw(head.transcript())
        .opaque(signature, length_bytes=2, minimum=1, maximum=65535)
        .build()
    )


def _ring(directory: Path, spki: bytes, oid: str = TEST_LOG_OID) -> KeyRing:
    path = write_pins(directory, [("Synthetic v2 Log", ORIGIN, spki)])
    lines = path.read_text(encoding="utf-8").split("\n")
    lines.insert(2, f'log_oid = "{oid}"')
    path.write_text("\n".join(lines), encoding="utf-8")
    return KeyRing.load(path)


Override = Callable[[int, int], Exchange | None]


@dataclass
class SyntheticV2Log:
    """Serves `served` (what the log hands out) under a head signed over `signed` (what it committed to)."""

    served: list[bytes]
    sth: bytes
    cap: int | None = None
    override: Override | None = None
    urls: list[str] = field(default_factory=list)

    def fetch(self, url: str, *, method: str = "GET", body: bytes | None = None) -> Exchange:
        self.urls.append(url)
        parts = urlsplit(url)
        assert parts.path == "/ct/v2/get-entries"
        query = parse_qs(parts.query)
        start, end = int(query["start"][0]), int(query["end"][0])
        if self.override is not None:
            special = self.override(start, end)
            if special is not None:
                return special
        # RFC9162§5.6¶7-¶8: partial and capped responses, sequential from start.
        last = min(end, len(self.served) - 1)
        if self.cap is not None:
            last = min(last, start + self.cap - 1)
        entries = [
            {"log_entry": base64.b64encode(leaf).decode(), "sct": "", "submitted_entry": {}}
            for leaf in self.served[start : last + 1]
        ]
        return _json(200, {"entries": entries, "sth": base64.b64encode(self.sth).decode()})


def _json(status: int, document: object, headers: tuple[tuple[str, str], ...] = ()) -> Exchange:
    payload = json.dumps(document).encode()
    return Exchange(
        status=status, reason="", headers=headers, body=payload, receipt=a_receipt("p-v2")
    )


@dataclass
class World:
    private: ec.EllipticCurvePrivateKey
    ring: KeyRing
    leaves: list[bytes]
    sth: bytes

    @property
    def head(self) -> SignedTreeHeadV2:
        return parse_sth_transitem(self.sth)

    def walk(self, log: SyntheticV2Log, *, page: int = 3) -> LogWalkV2:
        return LogWalkV2(
            origin=ORIGIN,
            head=self.head,
            ring=self.ring,
            fetcher=log,
            budget=WalkBudget(requests=50, page=page),
        )


@pytest.fixture
def world(tmp_path: Path) -> World:
    private, spki, _ = ephemeral_log()
    leaves = [_leaf(index) for index in range(7)]
    return World(private, _ring(tmp_path, spki), leaves, _sth(private, LOG_OID, leaves))


def test_v2_entries_hash_to_the_v2_sth(world: World) -> None:
    """RFC9162§5.6¶11 and §2.1.2: the full leaf list hashes to the root of a v2 STH verified against the
    pinned key and log_oid (RFC9162§4.4, §4.10¶7); only that equality makes the walk complete.
    """
    log = SyntheticV2Log(list(world.leaves), world.sth)
    report = world.walk(log).run()
    assert report.complete
    assert report.log_id == LOG_OID
    assert report.root_hash == world.head.tree_head.root_hash == merkle.tree_hash(world.leaves)
    assert (report.entries, report.tree_size, report.gaps, report.findings) == (7, 7, (), ())
    assert report.may_claim_absent(6)
    assert not report.may_claim_absent(7)
    assert log.urls[0] == f"{ORIGIN}/ct/v2/get-entries?start=0&end=2"
    assert all("/ct/v1/" not in url for url in log.urls)


def test_a_partial_page_is_a_cap_and_the_walk_continues_from_the_first_unreceived_index(
    world: World,
) -> None:
    """RFC9162§5.6¶8: a log MAY return fewer entries than asked, sequential from `start`."""
    log = SyntheticV2Log(list(world.leaves), world.sth, cap=2)
    report = world.walk(log, page=5).run()
    assert report.complete
    assert report.page_cap == 2
    assert log.urls[:2] == [
        f"{ORIGIN}/ct/v2/get-entries?start=0&end=4",
        f"{ORIGIN}/ct/v2/get-entries?start=2&end=3",
    ]


def test_an_empty_page_within_the_tree_is_unfetched_never_absent(world: World) -> None:
    """RFC9162§5.6¶9: an empty array is legal under skew, so the range stays unread, not absent."""

    def empty_at_three(start: int, end: int) -> Exchange | None:
        if start == 3:
            return _json(200, {"entries": [], "sth": base64.b64encode(world.sth).decode()})
        return None

    log = SyntheticV2Log(list(world.leaves), world.sth, override=empty_at_three)
    report = world.walk(log).run()
    assert [(gap.start, gap.end, gap.state) for gap in report.gaps] == [
        (3, 6, GapState.EMPTY_WITHIN_TREE)
    ]
    assert not report.complete
    assert report.root_hash is None  # a hole: the tree hash of a set with a gap is about nothing
    assert report.covers(6)
    assert not report.covers(4)
    assert not report.may_claim_absent(4)
    assert not report.may_claim_absent(0)


def test_a_v1_leaf_in_a_v2_response_is_a_finding_and_still_hashed(world: World) -> None:
    """RFC9162§5.6¶3: all leaves MUST be v2, yet an unreadable leaf is opaque input to the tree."""
    leaves = list(world.leaves)
    leaves[4] = _v1_leaf(4)
    sth = _sth(world.private, LOG_OID, leaves)
    mixed = World(world.private, world.ring, leaves, sth)
    report = mixed.walk(SyntheticV2Log(leaves, sth)).run()
    assert [(finding.code, finding.index) for finding in report.findings] == [("leaf-v1", 4)]
    assert "MUST be v2" in report.findings[0].detail
    assert (
        report.complete
    )  # the tree inventory is whole; the finding is about what the log put in it


def test_an_altered_leaf_leaves_the_walk_incomplete_however_the_counts_agree(world: World) -> None:
    """Completeness is the root, never the count (RFC9162§2.1.2): one changed byte and it is not complete."""
    served = list(world.leaves)
    served[2] = served[2][:-1] + bytes([served[2][-1] ^ 0x01])
    report = world.walk(SyntheticV2Log(served, world.sth)).run()
    assert report.entries == report.tree_size == 7
    assert report.gaps == ()
    assert report.root_hash is not None
    assert report.root_hash != report.head_root
    assert not report.complete
    assert not any(report.may_claim_absent(index) for index in range(7))


def test_errors_are_classified_per_section_5_and_never_retried_inside_the_pass(
    world: World,
) -> None:
    """RFC9162§5¶12: 500/503 transient, MAY retry unmodified; §5¶13: a 4xx is not resubmitted unmodified."""

    def failing(start: int, end: int) -> Exchange | None:
        if start == 0:
            return _json(
                503,
                {"type": "urn:ietf:params:trans:error:unavailable", "detail": "busy"},
                (("Retry-After", "120"),),
            )
        if start == 3:
            return _json(
                400,
                {
                    "type": "urn:ietf:params:trans:error:startUnknown",
                    "detail": "start is greater than the number of entries",
                },
            )
        return None

    log = SyntheticV2Log(list(world.leaves), world.sth, override=failing)
    report = world.walk(log).run()
    transient, request = report.errors
    assert (transient.error_class, transient.retry_unmodified, transient.retry_after) == (
        ErrorClass.TRANSIENT,
        True,
        "120",
    )
    assert (request.error_class, request.retry_unmodified, request.problem_type) == (
        ErrorClass.REQUEST,
        False,
        "startUnknown",
    )
    assert [(gap.start, gap.end, gap.state) for gap in report.gaps] == [
        (0, 3, GapState.UNREACHABLE),
        (3, 6, GapState.UNREACHABLE),
    ]
    assert len(log.urls) == 3
    assert not report.complete
    assert [classify_status(code) for code in (200, 500, 503, 404, 502)] == [
        None,
        ErrorClass.TRANSIENT,
        ErrorClass.TRANSIENT,
        ErrorClass.REQUEST,
        ErrorClass.UNCLASSIFIED,
    ]


def test_a_transport_failure_and_a_body_without_entries_are_gaps_not_an_empty_tree(
    world: World,
) -> None:
    def broken(start: int, end: int) -> Exchange | None:
        if start == 0:
            raise FetchFailure("refused", receipt=a_receipt("p-v2"))
        if start == 3:
            return _json(200, {"sth": base64.b64encode(world.sth).decode()})
        return None

    report = world.walk(SyntheticV2Log(list(world.leaves), world.sth, override=broken)).run()
    assert [error.error_class for error in report.errors] == [
        ErrorClass.TRANSPORT,
        ErrorClass.MALFORMED,
    ]
    assert report.missing() == 6
    assert not report.complete


def test_the_walk_refuses_a_head_it_cannot_verify(world: World, tmp_path: Path) -> None:
    """keys.verify_sth matches a v2 log_id on the pinned log_oid (RFC9162§4.4); no walk starts otherwise."""
    wrong = _sth(world.private, encode_oid(parse_oid_string(OTHER_LOG_OID)), world.leaves)
    with pytest.raises(VerificationError, match="names log"):
        LogWalkV2(
            origin=ORIGIN,
            head=parse_sth_transitem(wrong),
            ring=world.ring,
            fetcher=SyntheticV2Log(list(world.leaves), wrong),
        )
    _, stranger, _ = ephemeral_log()
    with pytest.raises(VerificationError):
        LogWalkV2(
            origin=ORIGIN,
            head=world.head,
            ring=_ring(tmp_path / "other", stranger),
            fetcher=SyntheticV2Log(list(world.leaves), world.sth),
        )


def test_the_sth_returned_with_the_entries_is_checked(world: World) -> None:
    """RFC9162§5.6¶10: the log MUST return its latest STH; a missing, unverified or divergent one is a finding."""
    other_tree = [_leaf(index + 100) for index in range(7)]
    divergent = base64.b64encode(_sth(world.private, LOG_OID, other_tree)).decode()
    behind = base64.b64encode(_sth(world.private, LOG_OID, world.leaves[:2])).decode()

    def odd_sths(start: int, end: int) -> Exchange | None:
        entries = [
            {"log_entry": base64.b64encode(leaf).decode()} for leaf in world.leaves[start : end + 1]
        ]
        sth = {0: None, 3: divergent, 6: behind}[start]
        document: dict[str, object] = {"entries": entries}
        if sth is not None:
            document["sth"] = sth
        return _json(200, document)

    report = world.walk(SyntheticV2Log(list(world.leaves), world.sth, override=odd_sths)).run()
    assert [finding.code for finding in report.findings] == [
        "sth-missing",
        "sth-divergent",
        "sth-behind",
    ]
    assert report.complete  # the walk's target is the head it was built with, not a response's STH


def test_a_leaf_served_twice_with_different_bytes_stops_the_walk_as_a_conflict(
    world: World,
) -> None:
    log = SyntheticV2Log(list(world.leaves), world.sth)
    walk = world.walk(log)
    assert walk.run().complete
    log.served[1] = _leaf(99)
    again = walk.run()
    assert again.conflicted
    assert not again.complete


def test_a_budget_stop_is_recorded_as_unread(world: World) -> None:
    walk = LogWalkV2(
        origin=ORIGIN,
        head=world.head,
        ring=world.ring,
        fetcher=SyntheticV2Log(list(world.leaves), world.sth),
        budget=WalkBudget(requests=1, page=3),
    )
    report = walk.run()
    assert [(gap.start, gap.end, gap.state) for gap in report.gaps] == [(3, 7, GapState.BUDGET)]
    assert not report.complete
    assert not report.may_claim_absent(5)
