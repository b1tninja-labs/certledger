"""`cl.dnssec-bind`: a DNSSEC status is bound to the RRset it covers, and combined along the alias chain.

Read through the primarysource `rfc_*` tools on 2026-11-14: RFC4035§4.3¶2-5 (the four statuses, each about "an
RRset"), RFC7673§3.1¶3 (the whole CNAME/DNAME chain MUST be secure) and RFC7673§3.4¶3 (bogus or indeterminate:
MUST NOT connect). The validator verdict arrives as data; `namespy` is not imported.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass

import pytest

from certledger.dane import MATCH_SHA256, SELECTOR_SPKI, USAGE_DANE_EE, TlsaRecord
from certledger.danegate import GateStatus, dane_gate
from certledger.dnssecbind import MAX_ALIASES, DnssecStatus, RRsetVerdict, bind, weakest

OWNER = "_443._tcp.host.test."
RECORD = TlsaRecord(USAGE_DANE_EE, SELECTOR_SPKI, MATCH_SHA256, b"\x00" * 32)


def test_a_secure_verdict_for_another_owner_name_does_not_open_the_gate() -> None:
    """RFC4035§4.3¶2: "secure" is a statement about one RRset. A verdict for `_443._tcp.other.test` says nothing
    about `_443._tcp.host.test`: bound to the name asked, it is indeterminate and the gate reads no record; handed
    in already bound to the other name, the gate refuses it as unbound."""
    elsewhere = RRsetVerdict("_443._tcp.other.test", "TLSA", DnssecStatus.SECURE)
    bound = bind(OWNER, "TLSA", [elsewhere])
    assert bound.status is DnssecStatus.INDETERMINATE
    assert bound.ignored == (elsewhere,)
    verdict = dane_gate(bound, [RECORD], [b"\x30\x00"], tlsa_owner=OWNER)
    assert verdict.status is GateStatus.UNUSABLE_RRSET
    assert verdict.match is None
    assert not verdict.authenticated
    misbound = bind("_443._tcp.other.test", "TLSA", [elsewhere])
    assert misbound.secure
    refused = dane_gate(misbound, [RECORD], [b"\x30\x00"], tlsa_owner=OWNER)
    assert refused.status is GateStatus.UNBOUND_STATUS
    assert refused.match is None
    assert not refused.authenticated


def test_a_verdict_for_another_type_at_the_same_name_does_not_bind() -> None:
    bound = bind(OWNER, "TLSA", [RRsetVerdict(OWNER, "TXT", DnssecStatus.SECURE)])
    assert bound.status is DnssecStatus.INDETERMINATE
    a_record = bind("host.test", "A", [RRsetVerdict("host.test", "A", DnssecStatus.SECURE)])
    assert dane_gate(a_record, [RECORD], [], tlsa_owner="host.test").status is (
        GateStatus.UNBOUND_STATUS
    )


def test_a_secure_cname_chain_binds_and_names_where_it_ended() -> None:
    """RFC7671§5.2¶3's shared-TA layout: the TLSA query name is a CNAME to a common RRset."""
    bound = bind(
        "_443._tcp.www1.example.test",
        "TLSA",
        [
            RRsetVerdict(
                "_443._tcp.www1.example.test",
                "CNAME",
                DnssecStatus.SECURE,
                target="tlsa._dane.example.test",
            ),
            RRsetVerdict("tlsa._dane.example.test", "TLSA", DnssecStatus.SECURE),
        ],
    )
    assert bound.secure
    assert bound.expanded
    assert bound.final_owner == "tlsa._dane.example.test."
    assert bound.covers("_443._TCP.WWW1.example.test.")


@pytest.mark.parametrize(
    ("link", "expected"),
    [
        (DnssecStatus.INSECURE, DnssecStatus.INSECURE),
        (DnssecStatus.INDETERMINATE, DnssecStatus.INDETERMINATE),
        (DnssecStatus.BOGUS, DnssecStatus.BOGUS),
    ],
)
def test_the_weakest_link_of_the_alias_chain_wins(
    link: DnssecStatus, expected: DnssecStatus
) -> None:
    """RFC7673§3.1¶3: the whole chain MUST be secure; RFC7673§3.4¶3: bogus or indeterminate stops the client."""
    bound = bind(
        OWNER,
        "TLSA",
        [
            RRsetVerdict(OWNER, "CNAME", link, target="tlsa.shared.test"),
            RRsetVerdict("tlsa.shared.test", "TLSA", DnssecStatus.SECURE),
        ],
    )
    assert bound.status is expected
    gated = dane_gate(bound, [RECORD], [b"\x30\x00"], tlsa_owner=OWNER)
    assert not gated.authenticated
    assert gated.match is None


def test_a_dname_rewrites_the_suffix() -> None:
    bound = bind(
        "_443._tcp.host.old.test",
        "TLSA",
        [
            RRsetVerdict("old.test", "DNAME", DnssecStatus.SECURE, target="new.test"),
            RRsetVerdict("_443._tcp.host.new.test", "TLSA", DnssecStatus.SECURE),
        ],
    )
    assert bound.secure
    assert bound.final_owner == "_443._tcp.host.new.test."


def test_an_alias_loop_is_indeterminate_not_secure() -> None:
    bound = bind(
        "a.test",
        "TLSA",
        [
            RRsetVerdict("a.test", "CNAME", DnssecStatus.SECURE, target="b.test"),
            RRsetVerdict("b.test", "CNAME", DnssecStatus.SECURE, target="a.test"),
        ],
    )
    assert bound.status is DnssecStatus.INDETERMINATE
    assert str(MAX_ALIASES) in bound.reason


def test_weakest_ranks_bogus_lowest_and_nothing_is_never_secure() -> None:
    assert weakest([DnssecStatus.SECURE, DnssecStatus.BOGUS, DnssecStatus.INSECURE]) is (
        DnssecStatus.BOGUS
    )
    assert weakest([]) is DnssecStatus.INDETERMINATE


class _FakeSecurityStatus(enum.Enum):
    """Shaped like `namespy.validate.SecurityStatus`: the same four lowercase values."""

    SECURE = "secure"
    BOGUS = "bogus"


@dataclass(frozen=True)
class _FakeVerdict:
    """Shaped like `namespy.validate.ValidationVerdict`: a status enum and a reason."""

    status: _FakeSecurityStatus
    reason: str


def test_a_validator_verdict_is_read_by_its_fields_and_bound_to_the_rrset_named() -> None:
    verdict = RRsetVerdict.from_validation(
        OWNER, "tlsa", _FakeVerdict(_FakeSecurityStatus.SECURE, "chain to the root anchor")
    )
    assert (verdict.owner, verdict.rtype, verdict.status) == (OWNER, "TLSA", DnssecStatus.SECURE)
    assert verdict.reason == "chain to the root anchor"


def test_an_alias_verdict_needs_a_target_and_others_must_not_have_one() -> None:
    with pytest.raises(ValueError, match="target"):
        RRsetVerdict("a.test", "CNAME", DnssecStatus.SECURE)
    with pytest.raises(ValueError, match="no alias target"):
        RRsetVerdict("a.test", "TLSA", DnssecStatus.SECURE, target="b.test")
    with pytest.raises(ValueError, match="validated"):
        RRsetVerdict("a.test", "TLSA", "validated")  # type: ignore[arg-type]
