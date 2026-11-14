"""`cl.names`: names come from the SAN, wildcards match one label, and hostile input is bounded.

There is no published vector set for this. The certificates below are assembled by hand from DER primitives
(the codec under test is not used to build them), and one test indexes the production corpus to check that the
index agrees with the store it was built from.
"""

from __future__ import annotations

import hashlib

import pytest
from _support import a_receipt
from test_entries import CORPUS, record_from

from certledger import EntryStore
from certledger.names import (
    MAX_NAMES_PER_CERTIFICATE,
    NameIndex,
    dns_names,
    presented_matches,
    wildcard_parents,
)


def tlv(tag: int, content: bytes) -> bytes:
    length = len(content)
    if length < 0x80:
        head = bytes([tag, length])
    else:
        octets = length.to_bytes((length.bit_length() + 7) // 8, "big")
        head = bytes([tag, 0x80 | len(octets)]) + octets
    return head + content


def seq(*parts: bytes) -> bytes:
    return tlv(0x30, b"".join(parts))


def san(*entries: bytes) -> bytes:
    return seq(*(tlv(0x82, entry) for entry in entries))


def certificate(*, san_value: bytes | None, cn: str | None = None) -> bytes:
    oid_alg = tlv(0x06, bytes.fromhex("2a864886f70d01010b"))
    algorithm = seq(oid_alg, tlv(0x05, b""))
    subject = seq(
        *(
            []
            if cn is None
            else [tlv(0x31, seq(tlv(0x06, bytes.fromhex("550403")), tlv(0x0C, cn.encode())))]
        )
    )
    validity = seq(tlv(0x17, b"250101000000Z"), tlv(0x17, b"260101000000Z"))
    spki = seq(seq(tlv(0x06, bytes.fromhex("2a8648ce3d0201"))), tlv(0x03, b"\x00" + b"\x04" * 8))
    extensions = []
    if san_value is not None:
        extensions.append(seq(tlv(0x06, bytes.fromhex("551d11")), tlv(0x04, san_value)))
    fields = [
        tlv(0xA0, tlv(0x02, b"\x02")),
        tlv(0x02, b"\x01"),
        algorithm,
        seq(),
        validity,
        subject,
        spki,
    ]
    if extensions:
        fields.append(tlv(0xA3, seq(*extensions)))
    return seq(seq(*fields), algorithm, tlv(0x03, b"\x00" + b"\x01" * 8))


def test_wildcard_matches_exactly_one_left_label() -> None:
    assert presented_matches("*.example.org", "a.example.org")
    assert not presented_matches("*.example.org", "example.org")
    assert not presented_matches("*.example.org", "a.b.example.org")
    assert wildcard_parents("a.b.example.org") == ("*.b.example.org",)
    assert wildcard_parents("localhost") == ()


def test_wildcard_in_a_non_leftmost_or_partial_label_is_ignored() -> None:
    names = dns_names(
        certificate(
            san_value=san(b"a.*.org", b"f*.example.org", b"**.example.org", b"*.ok.example")
        )
    )
    assert names.dns == ("*.ok.example",)
    assert set(names.invalid) == {b"a.*.org", b"f*.example.org", b"**.example.org"}
    assert not presented_matches("f*.example.org", "foo.example.org")


def test_names_are_case_folded() -> None:
    names = dns_names(certificate(san_value=san(b"WWW.Example.ORG")))
    assert names.dns == ("www.example.org",)
    assert presented_matches("WWW.Example.ORG", "www.EXAMPLE.org")


def test_ulabel_is_not_indexed_raw() -> None:
    names = dns_names(
        certificate(san_value=san("bücher.example".encode(), b"xn--bcher-kva.example"))
    )
    assert names.dns == ("xn--bcher-kva.example",)
    assert names.invalid == ("bücher.example".encode(),)


def test_empty_dnsname_and_ip_literal_san_are_not_names() -> None:
    ip = tlv(0x87, bytes([192, 0, 2, 1]))
    names = dns_names(certificate(san_value=seq(tlv(0x82, b""), ip, tlv(0x82, b"a.example"))))
    assert names.dns == ("a.example",)
    assert names.invalid == (b"",)


def test_cn_is_not_a_san() -> None:
    names = dns_names(certificate(san_value=None, cn="only-cn.example"))
    assert names.has_san is False
    assert names.dns == ()
    assert names.cn == ("only-cn.example",)


def test_no_san_certificate_reports_has_san_false() -> None:
    assert dns_names(certificate(san_value=None)).has_san is False


def test_a_hostile_san_is_bounded_and_never_raises() -> None:
    many = san(*[b"h%d.example" % number for number in range(MAX_NAMES_PER_CERTIFICATE + 500)])
    bounded = dns_names(certificate(san_value=many))
    assert len(bounded.dns) == MAX_NAMES_PER_CERTIFICATE
    assert bounded.truncated

    huge = dns_names(certificate(san_value=san(b"a" * 300 + b".example", b"b" * 64 + b".example")))
    assert huge.dns == ()
    assert len(huge.invalid) == 2

    valid = san(b"a.example")
    assert dns_names(certificate(san_value=valid[:-3])).invalid  # truncated extension value
    assert dns_names(b"\xff\xff").dns == ()  # not a certificate at all


def test_one_certificate_in_two_logs_is_one_name_hit() -> None:
    store = EntryStore()
    shared = None
    for log in CORPUS["logs"]:
        log_id = bytes.fromhex(log["head"]["log_id"])
        for entry in log["entries"]:
            record = record_from(entry, log["origin"], log_id)
            store.add(record)
    for identity, rows in store.certificates().items():
        if len({row.log_id for row in rows}) > 1:
            shared = (identity, rows)
            break
    assert shared is not None, "the corpus no longer holds a certificate present in two logs"
    identity, rows = shared
    assert rows[0].certificate is not None
    names = dns_names(rows[0].certificate)
    assert names.dns, "the shared certificate carries no dNSName"
    hits = NameIndex(store).by_name(names.dns[0])
    assert len(hits[identity]) == len(rows)
    assert {row.log_id for row in hits[identity]} == {row.log_id for row in rows}
    assert hashlib.sha256(b"").digest() != identity


@pytest.mark.parametrize("name", ["", "a..b", "-" * 64 + ".x", "a b.example", "a.example."])
def test_malformed_reference_names_never_match(name: str) -> None:
    assert not presented_matches("*.example", name)
    assert not presented_matches(name, "a.example")


def test_a_u_label_host_is_queried_as_its_a_label() -> None:
    """`cl.names-ulabel`, RFC9525§6.3¶3: a reference name's U-labels are converted to A-labels before comparing.

    The certificate presents the A-label (a dNSName is IA5String); the host is asked for in Unicode, in upper
    case and with a trailing dot, and finds it. A label that only looks like an A-label (`xn--zz`) is not a
    valid one and is not queried.
    """
    from test_entries import _x509_leaf

    from certledger.entries import EntryRecord
    from certledger.hostevidence import evidence, normalise_host
    from certledger.names import reference_name

    store = EntryStore()
    record = store.add(
        EntryRecord.from_bytes(
            log_id=b"\x07" * 32,
            index=0,
            leaf_input=_x509_leaf(certificate(san_value=san(b"xn--bcher-kva.example"))),
            extra_data=(0).to_bytes(3, "big"),
            receipt=a_receipt(),
        )
    )
    index = NameIndex(store)
    assert reference_name("bücher.example") == "xn--bcher-kva.example"
    assert reference_name("BÜCHER.Example") == "xn--bcher-kva.example"
    assert reference_name("xn--zz.example") is None
    assert (
        reference_name(chr(0xFF41) + ".example") is None
    )  # FULLWIDTH LATIN SMALL LETTER A is DISALLOWED
    assert list(index.by_name("bücher.example")) == [record.identity]
    assert presented_matches("xn--bcher-kva.example", "Bücher.example")
    assert presented_matches("*.example", "bücher.example")

    assert normalise_host("Bücher.example.") == ("xn--bcher-kva.example", None)
    assert normalise_host("xn--zz.example") == (None, "not an IDNA 2008 name")
    row = evidence("bücher.example", index, store, {}).row
    assert row["query"]["exact"] == "xn--bcher-kva.example"
    assert row["answer"]["exact"]["certificate_count"] == 1
