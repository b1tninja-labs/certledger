"""`cl.multi-path`: one request over several paths, and what the set of answers may claim.

The paths here are injected doubles with distinct `TrustClass` values. That proves the counting and the
classification and proves nothing about whether two real vantages are independent networks: that is
configuration and money (see the module docstring of `certledger.fanout`).
"""

from __future__ import annotations

from collections.abc import Hashable

import pytest

from certledger.fanout import Fanout, PathResponse, classify, fan_out
from certledger.path import Exchange, FetchFailure, TrustClass, Vantage
from certledger.receipt import Receipt
from certledger.states import State

URL = "https://log.example.test/ct/v1/get-sth"
LOCAL = Vantage("home", "here", 64500, TrustClass.LOCAL)
HOSTED = Vantage("cloud", "elsewhere", 64501, TrustClass.HOSTED)
ARCHIVE = Vantage("archive", "third", 64502, TrustClass.ARCHIVE)


def receipt_for(path_id: str, vantage: Vantage, body: bytes, over: dict[str, object]) -> Receipt:
    fields: dict[str, object] = {
        "path_id": path_id,
        "vantage": vantage.label(),
        "trust_class": vantage.trust_class.value,
        "request_target": "GET /ct/v1/get-sth",
        "started_utc": "2026-12-02T00:00:00+00:00",
        "duration_ms": 3,
        "peer_address": "192.0.2.1",
        "peer_port": 443,
        "peer_spki_sha256": "a" * 64,
        "status": 200,
        "response_sha256": Receipt.hash_response(body),
        "response_bytes": len(body),
    }
    fields.update(over)
    return Receipt(**fields)  # type: ignore[arg-type]


class FakePath:
    def __init__(
        self,
        path_id: str,
        vantage: Vantage,
        body: bytes | None = b"head-1",
        *,
        error: Exception | None = None,
        receipt_over: dict[str, object] | None = None,
    ) -> None:
        self.path_id = path_id
        self.vantage = vantage
        self.body = body
        self.error = error
        self.receipt_over = receipt_over or {}

    def fetch(self, url: str, *, method: str = "GET", body: bytes | None = None) -> Exchange:
        if self.error is not None:
            raise self.error
        assert self.body is not None
        receipt = receipt_for(self.path_id, self.vantage, self.body, self.receipt_over)
        return Exchange(receipt.status or 0, "OK", (), self.body, receipt)


def refusal(path_id: str, vantage: Vantage) -> FakePath:
    receipt = Receipt(
        path_id=path_id,
        vantage=vantage.label(),
        trust_class=vantage.trust_class.value,
        request_target="GET /ct/v1/get-sth",
        started_utc="2026-12-02T00:00:00+00:00",
        duration_ms=1,
        error="Unreachable: nope",
    )
    return FakePath(path_id, vantage, error=FetchFailure("nope", receipt=receipt))


def test_absence_needs_two_path_classes() -> None:
    one_class = fan_out(
        [FakePath("a", LOCAL), FakePath("b", Vantage("x", "y", 7, TrustClass.LOCAL))], URL
    )
    assert one_class.classification is Fanout.AGREE
    assert one_class.independent_classes == 1
    assert one_class.supports_absence is False
    assert one_class.observe(b"", URL).state is State.SINGLE_PATH

    two_classes = fan_out([FakePath("a", LOCAL), FakePath("b", HOSTED)], URL)
    assert two_classes.classification is Fanout.AGREE
    assert two_classes.independent_classes == 2
    assert two_classes.supports_absence is True
    assert two_classes.observe(b"", URL).state is State.VERIFIED

    # Two classes are configured, but one refused: the answer has one witness, so no absence.
    partial = fan_out([FakePath("a", LOCAL), refusal("b", HOSTED)], URL)
    assert partial.independent_classes == 1
    assert partial.supports_absence is False

    # An answer that cannot be attributed does not count, whatever its bytes say.
    nameless = fan_out(
        [FakePath("a", LOCAL), FakePath("b", HOSTED, receipt_over={"peer_address": None})], URL
    )
    assert nameless.classification is Fanout.PARTIAL
    assert nameless.independent_classes == 1
    assert nameless.supports_absence is False

    # On a tie between two different answers the first in configuration order is reported.
    tied = fan_out([FakePath("a", LOCAL, b"x"), FakePath("b", HOSTED, b"y")], URL)
    assert tied.classification is Fanout.ANSWERED_DIFFERENTLY
    assert [w.representative for w in tied.witnesses] == ["a"]
    assert tied.supports_absence is False

    with pytest.raises(ValueError, match="at least one"):
        fan_out([], URL)
    with pytest.raises(ValueError, match="distinct"):
        fan_out([FakePath("a", LOCAL), FakePath("a", HOSTED)], URL)


def test_agreement_is_every_path_answering_with_the_same_bytes() -> None:
    result = fan_out([FakePath("a", LOCAL), FakePath("b", HOSTED), FakePath("c", ARCHIVE)], URL)
    assert result.classification is Fanout.AGREE
    assert result.independent_classes == 3
    assert [w.representative for w in result.witnesses] == ["a", "b", "c"]
    assert result.refused == ()
    assert result.evidence == ()


def test_refused_on_all_is_unreachability_never_absence() -> None:
    result = fan_out([refusal("a", LOCAL), refusal("b", HOSTED)], URL)
    assert result.classification is Fanout.REFUSED_ON_ALL
    assert result.independent_classes == 0
    assert result.witnesses == ()
    assert result.supports_absence is False
    assert result.observe(b"", URL).state is State.UNREACHABLE
    assert all(r.receipt is not None and r.failure for r in result.responses)


def test_answered_differently_keeps_both_responses_as_proof() -> None:
    result = fan_out([FakePath("a", LOCAL, b"root-A"), FakePath("b", HOSTED, b"root-B")], URL)
    assert result.classification is Fanout.ANSWERED_DIFFERENTLY
    assert result.supports_absence is False
    assert result.observe(b"", URL).state is State.DIVERGENT
    proof = {e.path_id: e for e in result.evidence}
    assert proof["a"].body == b"root-A"
    assert proof["b"].body == b"root-B"
    assert proof["a"].sha256 != proof["b"].sha256
    assert proof["a"].receipt.response_sha256 == proof["a"].sha256
    assert proof["b"].receipt.path_id == "b"


def test_a_disagreement_outranks_a_refusal_on_a_third_path() -> None:
    result = fan_out(
        [FakePath("a", LOCAL, b"x"), FakePath("b", HOSTED, b"y"), refusal("c", ARCHIVE)], URL
    )
    assert result.classification is Fanout.ANSWERED_DIFFERENTLY
    assert len(result.evidence) == 2


def test_partial_is_corroborated_by_fewer_paths() -> None:
    result = fan_out([FakePath("a", LOCAL), refusal("b", HOSTED), FakePath("c", ARCHIVE)], URL)
    assert result.classification is Fanout.PARTIAL
    assert result.independent_classes == 2
    assert [r.path_id for r in result.refused] == ["b"]
    assert result.supports_absence is True


def test_a_single_configured_path_is_one_witness() -> None:
    result = fan_out([FakePath("a", LOCAL)], URL)
    assert result.classification is Fanout.AGREE
    assert result.independent_classes == 1
    assert result.supports_absence is False


def test_two_paths_of_one_class_are_one_witness() -> None:
    twin = Vantage("other-isp", "elsewhere", 64999, TrustClass.LOCAL)
    result = fan_out([FakePath("a", LOCAL), FakePath("b", twin)], URL)
    assert result.independent_classes == 1
    assert len(result.witnesses) == 1
    assert result.witnesses[0].path_ids == ("a", "b")
    assert result.supports_absence is False


def test_two_classes_in_one_autonomous_system_are_one_witness() -> None:
    same_as = Vantage("cloud", "elsewhere", LOCAL.autonomous_system, TrustClass.HOSTED)
    result = fan_out([FakePath("a", LOCAL), FakePath("b", same_as)], URL)
    assert len(result.witnesses) == 1
    assert result.independent_classes == 1
    assert result.supports_absence is False
    unknown = Vantage("cloud", "elsewhere", None, TrustClass.HOSTED)
    unknown2 = Vantage("archive", "elsewhere", None, TrustClass.ARCHIVE)
    result = fan_out([FakePath("a", unknown), FakePath("b", unknown2)], URL)
    assert len(result.witnesses) == 2, "an unknown AS is not a shared AS"
    assert result.independent_classes == 2


def test_a_shared_vantage_label_is_one_witness() -> None:
    result = classify(
        URL,
        "GET",
        tuple(_response(FakePath(name, LOCAL)) for name in ("a", "b")),
    )
    assert len(result.witnesses) == 1


def _response(path: FakePath) -> PathResponse:
    exchange = path.fetch(URL)
    return PathResponse(path.path_id, path.vantage, exchange, exchange.receipt, None, None)


@pytest.mark.parametrize(
    ("over", "reason"),
    [
        ({"peer_address": None}, "no peer identity"),
        ({"peer_spki_sha256": None}, "no peer identity"),
        ({"response_sha256": "0" * 64}, "hash does not match"),
        ({"path_id": "someone-else"}, "receipt names path"),
        ({"trust_class": "archive"}, "receipt names class"),
        ({"status": 503}, "refused"),
    ],
)
def test_an_answer_without_provenance_cannot_count(over: dict[str, object], reason: str) -> None:
    result = fan_out([FakePath("a", LOCAL), FakePath("b", HOSTED, receipt_over=over)], URL)
    assert result.classification is Fanout.PARTIAL
    assert result.independent_classes == 1
    assert result.supports_absence is False
    (rejected,) = result.refused
    assert rejected.path_id == "b"
    assert rejected.reason is not None
    assert reason in rejected.reason


def test_an_unattributable_answer_is_unauthenticated_not_agreement() -> None:
    result = fan_out(
        [FakePath("a", LOCAL), FakePath("b", HOSTED, receipt_over={"peer_address": None})], URL
    )
    observation = result.observe(b"", URL)
    assert observation.state is State.SINGLE_PATH
    assert observation.alert is True
    assert observation.classes == ("local",)
    only = fan_out([FakePath("b", HOSTED, receipt_over={"peer_address": None})], URL)
    assert only.classification is Fanout.REFUSED_ON_ALL
    assert only.observe(b"", URL).state is State.UNAUTHENTICATED


def test_an_unexpected_exception_is_a_refusal_not_a_stop() -> None:
    result = fan_out(
        [FakePath("a", LOCAL, error=ValueError("bad url")), FakePath("b", HOSTED)], URL
    )
    assert result.classification is Fanout.PARTIAL
    assert result.refused[0].failure == "ValueError: bad url"
    assert result.refused[0].receipt is None


def test_identity_ignores_encoding_differences_but_not_content() -> None:
    def sized(body: bytes) -> Hashable:
        return body.strip()

    paths = [FakePath("a", LOCAL, b"head"), FakePath("b", HOSTED, b"head\n")]
    assert fan_out(paths, URL).classification is Fanout.ANSWERED_DIFFERENTLY
    assert fan_out(paths, URL, identity=sized).classification is Fanout.AGREE

    def broken(body: bytes) -> Hashable:
        raise ValueError("unparseable")

    assert fan_out(paths, URL, identity=broken).classification is Fanout.ANSWERED_DIFFERENTLY


def test_configuration_errors_are_refused_up_front() -> None:
    with pytest.raises(ValueError, match="at least one"):
        fan_out([], URL)
    with pytest.raises(ValueError, match="distinct"):
        fan_out([FakePath("a", LOCAL), FakePath("a", HOSTED)], URL)


def test_head_of_replaces_the_digest_head() -> None:
    from certledger.heads import HeadRecord

    def head_of(exchange: Exchange) -> HeadRecord:
        if exchange.body == b"bad":
            raise ValueError("not an sth")
        return HeadRecord(
            b"L", 5, b"r" * 32, 0, "2026-12-02T00:00:00+00:00", exchange.receipt, False
        )

    ok = fan_out([FakePath("a", LOCAL, b"x"), FakePath("b", HOSTED, b"x")], URL)
    assert ok.observe(b"L", URL, head_of=head_of).state is State.VERIFIED
    bad = fan_out([FakePath("a", LOCAL, b"bad"), FakePath("b", HOSTED, b"bad")], URL)
    observation = bad.observe(b"L", URL, head_of=head_of)
    assert observation.state is State.UNREACHABLE
    assert "head unreadable" in observation.explanation()
