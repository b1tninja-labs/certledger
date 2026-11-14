"""`cl.sct-channels`: the observer's ClientHello, read offline, and what it means for the artifact.

The ClientHello is the real one `ssl` produces for `endpoint`'s own context, captured through a memory BIO: no
socket is opened. RFC 6962 section 3.3 paragraph 10 and RFC 9162 section 8.1.1 paragraph 1 require all three
SCT channels; RFC 6962 section 3.3.1 paragraph 3, RFC 6066 section 8 paragraph 16 and RFC 9846 section 4.5.1
paragraph 6 forbid a server to use the TLS-level ones unasked; RFC 9162 section 8.1.6 paragraph 2 forbids
evaluating compliance without transparency_info and status_request in the ClientHello.
"""

from __future__ import annotations

import pytest

from certledger import endpoint
from certledger.sctchannels import (
    NOT_REQUESTED,
    OBSERVED,
    SIGNED_CERTIFICATE_TIMESTAMP,
    STATUS_REQUEST,
    TRANSPARENCY_INFO,
    UNOBSERVED,
    ClientHelloError,
    client_hello,
    client_hello_extensions,
    endpoint_channels,
    for_client_hello,
)


def _record(extensions: list[tuple[int, bytes]]) -> bytes:
    """A minimal TLS record holding a ClientHello with these extensions."""
    block = b"".join(t.to_bytes(2, "big") + len(d).to_bytes(2, "big") + d for t, d in extensions)
    body = (
        b"\x03\x03"
        + bytes(32)
        + b"\x00"
        + b"\x00\x02\x13\x01"
        + b"\x01\x00"
        + len(block).to_bytes(2, "big")
        + block
    )
    message = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + len(message).to_bytes(2, "big") + message


def test_the_client_hello_requests_no_sct_channel_and_the_artifact_says_so() -> None:
    """The ClientHello `endpoint` sends carries none of 5, 18, 52; the channels and the limits say so."""
    flight = client_hello(endpoint._unverified_context(), "example.test")
    extensions = client_hello_extensions(flight)
    assert 0 in extensions  # server_name: the parse found real extensions, not an empty block
    assert STATUS_REQUEST not in extensions
    assert SIGNED_CERTIFICATE_TIMESTAMP not in extensions
    assert TRANSPARENCY_INFO not in extensions

    channels = endpoint_channels(x509_read=True)
    assert channels.as_dict() == {
        "x509_extension": OBSERVED,
        "tls_extension": NOT_REQUESTED,
        "ocsp_staple": NOT_REQUESTED,
        "transparency_info": NOT_REQUESTED,
    }
    assert channels.may_evaluate_compliance is False
    assert endpoint_channels(x509_read=False).x509_extension == UNOBSERVED

    assert endpoint.SCT_CHANNEL_LIMIT in endpoint.LIMITS
    assert endpoint.SCT_CHANNEL_LIMIT in endpoint.document([])["limits"]
    for named in ("X.509", "(18)", "(5)", "(52)", "compliance"):
        assert named in endpoint.SCT_CHANNEL_LIMIT


def test_compliance_may_be_evaluated_only_when_every_tls_channel_was_requested() -> None:
    """RFC 9162 section 8.1.6 paragraph 2, and 18 for v1 SCTs (RFC 6962 section 3.3.1 paragraph 3)."""
    every = [(0, b""), (STATUS_REQUEST, b"\x01\x00\x00\x00\x00"), (18, b""), (52, b"")]
    extensions = client_hello_extensions(_record(every))
    assert extensions == (0, 5, 18, 52)
    full = for_client_hello(extensions, x509_read=True, observed=["ocsp_staple"])
    assert full.may_evaluate_compliance
    assert full.ocsp_staple == OBSERVED
    assert full.tls_extension == UNOBSERVED  # asked, and what came back was not read: not "absent"

    for missing in (5, 18, 52):
        partial = for_client_hello([t for t, _ in every if t != missing], x509_read=True)
        assert not partial.may_evaluate_compliance

    with pytest.raises(ValueError, match="not requested"):
        for_client_hello([0], x509_read=True, observed=["tls_extension"])
    with pytest.raises(ValueError, match="unknown"):
        for_client_hello([0], x509_read=True, observed=["carrier_pigeon"])


def test_a_client_hello_split_across_records_is_read_whole_and_garbage_is_refused() -> None:
    record = _record([(0, b""), (5, b"")])
    message = record[5:]
    split = (
        b"\x16\x03\x01"
        + (10).to_bytes(2, "big")
        + message[:10]
        + b"\x16\x03\x01"
        + len(message[10:]).to_bytes(2, "big")
        + message[10:]
    )
    assert client_hello_extensions(split) == (0, 5)
    for junk in (b"", b"\x17\x03\x03\x00\x01\x00", record[:-1], b"\x16\x03\x01\x00\x01\x02"):
        with pytest.raises(ClientHelloError):
            client_hello_extensions(junk)
