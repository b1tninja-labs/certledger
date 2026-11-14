"""`cl.dane-reference-ids`: the names a DANE client checks and sends, from the TLSA owner name and DNSSEC status.

Read through the primarysource `rfc_*` tools on 2026-11-14: RFC7671§10.2¶2-3 (SNI and the primary name are the TLSA
base domain), RFC7671§7¶4 (a secure CNAME expansion supplies both), RFC7673§3.3¶1 (the SRV target is the base
domain), RFC7673§4.1¶2-3 (an insecure SRV MUST NOT add the target; a secure one adds both) and RFC7673§3.1¶4.
"""

from __future__ import annotations

import datetime

import pytest

from certledger.danenames import (
    ReferenceIdError,
    host_reference_ids,
    names_of,
    srv_reference_ids,
    tlsa_base_domain,
)
from certledger.danepath import TaStatus, validate_dane_ta
from certledger.dnssecbind import DnssecStatus, RRsetVerdict, bind

NOW = datetime.datetime(2026, 11, 14, tzinfo=datetime.UTC)


@pytest.mark.parametrize("status", [DnssecStatus.INSECURE, "indeterminate", DnssecStatus.BOGUS])
def test_an_insecure_srv_never_adds_the_target_as_a_reference_identifier(
    status: DnssecStatus | str,
) -> None:
    """RFC7673§4.1¶2: with an insecure SRV the identifiers "MUST NOT include the SRV target server hostname";
    RFC7673§3.1¶4: DANE does not apply, so the TLSA records under the target are not used either."""
    ids = srv_reference_ids("im.example.test", "xmpp23.hosting.example.net", status)
    assert names_of(ids) == ["im.example.test"]
    assert "xmpp23.hosting.example.net" not in names_of(ids)
    assert ids.sni == "im.example.test"
    assert ids.dane_applies is False
    result = validate_dane_ta([], [b"\x30\x00"], NOW, ids)
    assert result.status is TaStatus.NO_CANDIDATE
    assert not result.authenticated


def test_a_secure_srv_checks_the_target_first_and_the_service_domain_too() -> None:
    """RFC7673§4.1¶3 (both names), RFC7671§10.2¶3 (the TLSA base domain, the target, is primary) and ¶2 (SNI)."""
    ids = srv_reference_ids(
        "im.example.test",
        "xmpp23.hosting.example.net.",
        DnssecStatus.SECURE,
        tlsa_owner="_5222._tcp.xmpp23.hosting.example.net",
        service="xmpp-client",
    )
    assert names_of(ids) == [
        "xmpp23.hosting.example.net",
        "im.example.test",
        "_xmpp-client.im.example.test",
    ]
    assert ids.primary.kind == "DNS-ID"
    assert ids.references[2].kind == "SRV-ID"
    assert ids.sni == "xmpp23.hosting.example.net"
    assert ids.dane_applies


def test_a_secure_srv_whose_tlsa_is_not_under_the_target_is_refused() -> None:
    with pytest.raises(ReferenceIdError, match=r"RFC7673§3\.3"):
        srv_reference_ids(
            "im.example.test",
            "xmpp.example.net",
            DnssecStatus.SECURE,
            tlsa_owner="_5222._tcp.other.test",
        )


def test_the_srv_status_may_be_a_bound_chain_and_one_insecure_alias_makes_it_insecure() -> None:
    """RFC7673§3.1¶3: the whole CNAME/DNAME chain of the SRV answer MUST be secure."""
    chain = bind(
        "_xmpp-client._tcp.im.example.test",
        "SRV",
        [
            RRsetVerdict(
                "_xmpp-client._tcp.im.example.test",
                "CNAME",
                DnssecStatus.INSECURE,
                target="_xmpp-client._tcp.hosted.test",
            ),
            RRsetVerdict("_xmpp-client._tcp.hosted.test", "SRV", DnssecStatus.SECURE),
        ],
    )
    ids = srv_reference_ids("im.example.test", "xmpp.hosted.test", chain)
    assert names_of(ids) == ["im.example.test"]


def test_the_tlsa_base_domain_is_the_one_identifier_for_a_direct_connection() -> None:
    """RFC7671§10.2¶3: the primary name MUST be the TLSA base domain; ¶2: it is also the SNI."""
    ids = host_reference_ids("_443._tcp.WWW.Example.Test.", "www.example.test")
    assert names_of(ids) == ["www.example.test"]
    assert ids.sni == ids.base_domain == "www.example.test"


def test_a_secure_cname_expansion_makes_the_expanded_name_primary_and_sni() -> None:
    """RFC7671§7¶4: the expanded name MUST be the SNI HostName and the primary reference identifier."""
    expansion = bind(
        "www.example.test",
        "A",
        [
            RRsetVerdict("www.example.test", "CNAME", DnssecStatus.SECURE, target="edge.cdn.test"),
            RRsetVerdict("edge.cdn.test", "A", DnssecStatus.SECURE),
        ],
    )
    ids = host_reference_ids("_443._tcp.edge.cdn.test", "www.example.test", expansion=expansion)
    assert names_of(ids) == ["edge.cdn.test"]
    assert ids.sni == "edge.cdn.test"


@pytest.mark.parametrize("expansion", [None, DnssecStatus.INSECURE, DnssecStatus.INDETERMINATE])
def test_an_expanded_base_domain_without_a_secure_expansion_is_refused(
    expansion: DnssecStatus | None,
) -> None:
    with pytest.raises(ReferenceIdError, match=r"RFC7671§7¶4"):
        host_reference_ids("_443._tcp.edge.cdn.test", "www.example.test", expansion=expansion)


def test_a_bound_expansion_must_end_at_the_tlsa_base_domain() -> None:
    expansion = bind(
        "www.example.test",
        "A",
        [
            RRsetVerdict("www.example.test", "CNAME", DnssecStatus.SECURE, target="edge.cdn.test"),
            RRsetVerdict("edge.cdn.test", "A", DnssecStatus.SECURE),
        ],
    )
    with pytest.raises(ReferenceIdError, match="not at the TLSA base domain"):
        host_reference_ids("_443._tcp.other.cdn.test", "www.example.test", expansion=expansion)


@pytest.mark.parametrize(
    "owner",
    [
        "www.example.test",
        "_443.www.example.test",
        "_0443._tcp.a.test",
        "_70000._tcp.a.test",
        "_443._icmp.a.test",
    ],
)
def test_a_name_that_is_not_a_tlsa_owner_name_is_refused(owner: str) -> None:
    with pytest.raises(ReferenceIdError):
        tlsa_base_domain(owner)


def test_tlsa_base_domain_reads_port_protocol_and_base() -> None:
    assert tlsa_base_domain("_25._tcp.mail.example.com.") == (25, "tcp", "mail.example.com")
