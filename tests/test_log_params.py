"""`cl.log-params`: a log's RFC 9162 section 4.1 parameters, and UNKNOWN when one was never recorded.

RFC 9162 section 4.1 paragraph 1 makes the parameters immutable and the basis for verifying log artifacts;
paragraph 2 lists them (MMD, STH Frequency Count, version, signature algorithm, Final STH among them). The pin
carries none of these, so the audits that need them read them from a `LogParameterBook`, and the first test is
the rule that protects the rest: a parameter nobody recorded is not given a default.
"""

from __future__ import annotations

import base64
import datetime
from pathlib import Path

import pytest
from _support import a_receipt, ephemeral_log, sign_v1_head, write_pins
from cryptography.hazmat.primitives.asymmetric import ec
from ctspy import merkle
from ctspy.errors import VerificationError

from certledger import HeadStore, KeyRing, UnknownLogKey
from certledger.availability import AvailabilityTracker
from certledger.frequency import audit_frequency
from certledger.frozen import audit_frozen
from certledger.logparams import LogParameterBook, LogParameters, ParameterProblem, Verdict
from certledger.sthaudit import audit_freshness

ORIGIN = "https://log.test"
T0 = 1_700_000_000_000


@pytest.fixture
def pinned(tmp_path: Path) -> tuple[ec.EllipticCurvePrivateKey, KeyRing]:
    private, spki, _ = ephemeral_log()
    return private, KeyRing.load(write_pins(tmp_path / "pins", [("Test Log", ORIGIN, spki)]))


def _write(tmp_path: Path, body: str) -> Path:
    path = tmp_path / "params.toml"
    path.write_text(body, encoding="utf-8")
    return path


def test_a_pin_without_mmd_cannot_audit_mmd(
    pinned: tuple[ec.EllipticCurvePrivateKey, KeyRing],
) -> None:
    """RFC9162§4.1¶2 sets no MMD limit, so none can be assumed: every MMD audit answers UNKNOWN."""
    private, ring = pinned
    pin = ring.for_origin(ORIGIN)
    params = LogParameterBook.empty().for_pin(pin)
    assert params.mmd is None
    assert params.missing("mmd", "sth_frequency_count", "version") == (
        "mmd",
        "sth_frequency_count",
        "version",
    )

    store = HeadStore()
    head = store.accept(
        sign_v1_head(private, T0, 1, merkle.tree_hash([b"a"])),
        ring,
        origin=ORIGIN,
        receipt=a_receipt(),
    )
    freshness = audit_freshness(head, params)
    assert freshness.verdict is Verdict.UNKNOWN
    assert "MMD" in freshness.unknown[0]
    frequency = audit_frequency(store.history(pin.log_id), params)
    assert frequency.verdict is Verdict.UNKNOWN
    assert "mmd" in frequency.unknown[0]
    availability = AvailabilityTracker().audit(
        pin.log_id, now=datetime.datetime.now(datetime.UTC), params=params
    )
    assert availability.verdict is Verdict.UNKNOWN
    assert audit_frozen(store.history(pin.log_id), params).verdict is Verdict.UNKNOWN


def test_the_book_reads_parameters_and_verifies_the_final_sth(
    tmp_path: Path, pinned: tuple[ec.EllipticCurvePrivateKey, KeyRing]
) -> None:
    """RFC9162§4.1¶2 and §4.13¶2: a Final STH is believed only after the pinned key verifies it."""
    private, ring = pinned
    root = merkle.tree_hash([b"a", b"b"])
    final = sign_v1_head(private, T0, 2, root)
    path = _write(
        tmp_path,
        f'[[log]]\norigin = "{ORIGIN}/"\nmmd_seconds = 86400\nsth_frequency_count = 24\n'
        'version = 1\nsignature_algorithm = "ecdsa_secp256r1_sha256"\nfrozen = true\n'
        f"[log.final_sth]\ntree_size = 2\ntimestamp = {T0}\n"
        f'root_hash = "{base64.b64encode(root).decode()}"\n'
        f'signature = "{base64.b64encode(final.signature).decode()}"\n',
    )
    book = LogParameterBook.load(path, ring)
    params = book.for_pin(ring.for_origin(ORIGIN))
    assert params.mmd == datetime.timedelta(days=1)
    assert params.sth_frequency_count == 24
    assert params.version == 1
    assert params.frozen is True
    assert params.final_sth is not None
    assert params.final_sth.same_tree(2, root)


def test_a_final_sth_the_pin_did_not_sign_is_refused(
    tmp_path: Path, pinned: tuple[ec.EllipticCurvePrivateKey, KeyRing]
) -> None:
    _, ring = pinned
    stranger, _, _ = ephemeral_log()
    forged = sign_v1_head(stranger, T0, 2, merkle.tree_hash([b"a", b"b"]))
    params = LogParameters.unknown(ring.for_origin(ORIGIN))
    with pytest.raises(VerificationError):
        params.with_final_sth(forged, ring)


def test_an_open_log_is_a_recorded_fact(
    tmp_path: Path, pinned: tuple[ec.EllipticCurvePrivateKey, KeyRing]
) -> None:
    _, ring = pinned
    book = LogParameterBook.load(
        _write(tmp_path, f'[[log]]\norigin = "{ORIGIN}"\nfrozen = false\n'), ring
    )
    params = book.for_pin(ring.for_origin(ORIGIN))
    assert params.frozen is False
    assert audit_frozen((), params).verdict is Verdict.HOLDS


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("version = 3\n", "not 1 or 2"),
        ("mmd_seconds = 0\n", "not a merge delay"),
        ("sth_frequency_count = 0\n", "forbids every STH"),
        ("frozen = true\n", "needs a"),
        ('mmd_seconds = "a day"\n', "not an integer"),
    ],
)
def test_unusable_parameters_are_refused_at_load(
    tmp_path: Path, pinned: tuple[ec.EllipticCurvePrivateKey, KeyRing], body: str, message: str
) -> None:
    _, ring = pinned
    with pytest.raises(ParameterProblem, match=message):
        LogParameterBook.load(_write(tmp_path, f'[[log]]\norigin = "{ORIGIN}"\n{body}'), ring)


def test_parameters_for_an_unpinned_origin_are_refused(
    tmp_path: Path, pinned: tuple[ec.EllipticCurvePrivateKey, KeyRing]
) -> None:
    _, ring = pinned
    with pytest.raises(UnknownLogKey):
        LogParameterBook.load(_write(tmp_path, '[[log]]\norigin = "https://other.test"\n'), ring)
