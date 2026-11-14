"""A log's declared parameters, held beside its pin, and what an audit may say when one is missing.

`cl.log-params`, RFC 9162 section 4.1 paragraphs 1-2: a log "is defined by a collection of immutable
parameters, which are used by clients to communicate with the log and to verify log artifacts", and except
for the Final STH each "MUST be established before the log operator begins to operate the log". `LogPin`
(`keys.py`) carries the public key, the base URL and the Log ID - the parameters a signature check needs - and
none of the ones an *audit* needs: the Maximum Merge Delay, the STH Frequency Count, the protocol version, the
signature algorithm and the Final STH. This module holds those, keyed by the pin's origin and v1 log_id, so
`keys.py` stays the authority on which key is trusted and this file only adds what the log promised.

Three rules, each a place where a convenient default would lie.

**A missing parameter is UNKNOWN, never a default.** RFC 9162 section 4.1 paragraph 2 deliberately sets no
limit on the MMD, so there is no value this code could assume that would be the log's. An audit that needs
a parameter the book does not hold answers `Verdict.UNKNOWN` and names the parameter, which is the I8 rule
("an unread or unverifiable fact is recorded as unknown") applied to configuration.

**The Final STH is believed only through the pinned key.** Section 4.1 paragraph 2 requires it as a
`signed_tree_head_v2` TransItem, and section 4.13 paragraph 2 says it is published out of band. Out of band is
exactly where an attacker would plant one, so `LogParameters.with_final_sth` verifies it with
`keys.verify_sth` against the pin for that origin before it is recorded (trust model I2). A v1 head is accepted
too, because the deployed logs are v1 and a frozen v1 log's last head is the same kind of commitment.

**"Not frozen" is a statement, not an absence.** Section 4.1 paragraph 2 says the Final STH "should not be
provided" while a log accepts entries, so a book with no Final STH could mean "open" or "nobody looked". The
book records which: `frozen=False` is a reviewed fact, and an entry that says neither leaves the frozen-log
audit UNKNOWN.
"""

from __future__ import annotations

import base64
import binascii
import datetime
import tomllib
from dataclasses import dataclass, replace
from enum import StrEnum
from pathlib import Path

from ctspy.sth import SignedTreeHeadV1, SignedTreeHeadV2

from .errors import CertLedgerError
from .keys import KeyRing, LogPin, verify_sth

__all__ = [
    "FinalSth",
    "LogParameterBook",
    "LogParameters",
    "ParameterProblem",
    "Verdict",
]


class ParameterProblem(CertLedgerError):
    """A parameter file entry that cannot be used: malformed, contradictory, or unverifiable."""


class Verdict(StrEnum):
    """What an audit concluded. UNKNOWN is a first-class answer, not a failure to answer."""

    HOLDS = "HOLDS"
    VIOLATED = "VIOLATED"
    UNKNOWN = "UNKNOWN"


@dataclass(frozen=True, slots=True)
class FinalSth:
    """A frozen log's Final STH (RFC 9162 section 4.1 paragraph 2), after its signature verified.

    Only `LogParameters.with_final_sth` builds one from a signed head; the fields are what the audits compare.
    `log_id` is the v1 key hash of the pin that verified it, so a Final STH cannot be filed under another log.
    """

    log_id: bytes
    tree_size: int
    root_hash: bytes
    timestamp: int

    def same_tree(self, tree_size: int, root_hash: bytes) -> bool:
        return tree_size == self.tree_size and root_hash == self.root_hash


@dataclass(frozen=True, slots=True)
class LogParameters:
    """The RFC 9162 section 4.1 parameters an audit needs, for one pinned log. None means not recorded."""

    origin: str
    log_id: bytes
    mmd: datetime.timedelta | None = None
    sth_frequency_count: int | None = None
    version: int | None = None
    signature_algorithm: str | None = None
    frozen: bool | None = None
    """True with a `final_sth`, False when the log is recorded as open, None when nobody recorded either."""
    final_sth: FinalSth | None = None
    source: str = "<unrecorded>"

    def __post_init__(self) -> None:
        if self.mmd is not None and self.mmd <= datetime.timedelta(0):
            raise ParameterProblem(f"{self.origin}: an MMD of {self.mmd} is not a merge delay")
        if self.sth_frequency_count is not None and self.sth_frequency_count < 1:
            raise ParameterProblem(
                f"{self.origin}: an STH Frequency Count of {self.sth_frequency_count} forbids every STH"
            )
        if self.version is not None and self.version not in (1, 2):
            # Section 4.1 paragraph 2: "currently 1 or 2".
            raise ParameterProblem(f"{self.origin}: protocol version {self.version} is not 1 or 2")
        if self.frozen is True and self.final_sth is None:
            raise ParameterProblem(
                f"{self.origin}: recorded as frozen without a verified Final STH; frozen at what?"
            )
        if self.frozen is False and self.final_sth is not None:
            raise ParameterProblem(f"{self.origin}: recorded as open and given a Final STH")
        if self.final_sth is not None and self.final_sth.log_id != self.log_id:
            raise ParameterProblem(f"{self.origin}: the Final STH was verified for another log")

    @classmethod
    def unknown(cls, pin: LogPin) -> LogParameters:
        """Parameters for a pin nobody described: every audit that needs one answers UNKNOWN."""
        return cls(origin=pin.origin, log_id=pin.log_id)

    def missing(self, *names: str) -> tuple[str, ...]:
        """Which of the named parameters are not recorded, so an audit can say what it lacked."""
        return tuple(name for name in names if getattr(self, name) is None)

    def with_final_sth(
        self, sth: SignedTreeHeadV1 | SignedTreeHeadV2, ring: KeyRing
    ) -> LogParameters:
        """Record a Final STH, after `keys.verify_sth` checks it against the key pinned for this origin.

        The pin is chosen by this entry's origin, never by the artifact (A7), and a pin whose log_id is not
        this entry's refuses the head rather than filing it under the wrong log.
        """
        pin = verify_sth(sth, ring, origin=self.origin)
        if pin.log_id != self.log_id:
            raise ParameterProblem(
                f"{self.origin}: the pin for that origin is log {pin.log_id.hex()}, not "
                f"{self.log_id.hex()}"
            )
        if isinstance(sth, SignedTreeHeadV2):
            fields = (sth.tree_head.tree_size, sth.tree_head.root_hash, sth.tree_head.timestamp)
        else:
            fields = (sth.tree_size, sth.root_hash, sth.timestamp)
        final = FinalSth(
            log_id=pin.log_id, tree_size=fields[0], root_hash=fields[1], timestamp=fields[2]
        )
        return replace(self, frozen=True, final_sth=final)


@dataclass(frozen=True, slots=True)
class LogParameterBook:
    """Parameters per pinned log, keyed by (origin, log_id) exactly as the pin is."""

    entries: tuple[LogParameters, ...]
    source: str

    @classmethod
    def empty(cls) -> LogParameterBook:
        return cls(entries=(), source="<empty>")

    def for_pin(self, pin: LogPin) -> LogParameters:
        """The parameters recorded for this pin, or an all-unknown entry. Never a guessed default."""
        for entry in self.entries:
            if entry.log_id == pin.log_id and _same_origin(entry.origin, pin.origin):
                return entry
        return LogParameters.unknown(pin)

    @classmethod
    def load(cls, manifest: Path | str, ring: KeyRing) -> LogParameterBook:
        """Read `[[log]]` tables naming a pinned origin, and verify any Final STH against that pin.

        Fields: `origin` (required, must be pinned in `ring`), `mmd_seconds`, `sth_frequency_count`,
        `version`, `signature_algorithm`, `frozen`, and for a frozen log a `[log.final_sth]` table with
        `tree_size`, `timestamp`, `root_hash` and `signature` (base64, the v1 digitally-signed struct).
        """
        path = Path(manifest)
        try:
            data = tomllib.loads(path.read_text(encoding="utf-8"))
        except (tomllib.TOMLDecodeError, OSError) as exc:
            raise ParameterProblem(f"{path} cannot be read: {exc}") from exc
        tables = data.get("log", [])
        if not isinstance(tables, list):
            raise ParameterProblem(f"{path}: [[log]] must be a list of tables")
        entries: list[LogParameters] = []
        for index, table in enumerate(tables):
            if not isinstance(table, dict) or "origin" not in table:
                raise ParameterProblem(f"{path}: log #{index} must be a table with an origin")
            entries.append(_entry(path, index, table, ring))
        keys = [(entry.origin.rstrip("/"), entry.log_id) for entry in entries]
        if len(set(keys)) != len(keys):
            raise ParameterProblem(f"{path}: a log is described twice")
        return cls(entries=tuple(entries), source=str(path))


def _entry(path: Path, index: int, table: dict[str, object], ring: KeyRing) -> LogParameters:
    origin = str(table["origin"])
    pin = ring.for_origin(origin)
    where = f"{path} log #{index}"
    mmd_seconds = table.get("mmd_seconds")
    frozen = table.get("frozen")
    if frozen is not None and not isinstance(frozen, bool):
        raise ParameterProblem(f"{where}: frozen must be true or false")
    params = LogParameters(
        origin=pin.origin,
        log_id=pin.log_id,
        mmd=None if mmd_seconds is None else datetime.timedelta(seconds=_int(where, mmd_seconds)),
        sth_frequency_count=_optional_int(where, table.get("sth_frequency_count")),
        version=_optional_int(where, table.get("version")),
        signature_algorithm=_optional_str(table.get("signature_algorithm")),
        frozen=False if frozen is False else None,
        source=where,
    )
    final = table.get("final_sth")
    if final is None:
        if frozen is True:
            raise ParameterProblem(f"{where}: frozen = true needs a [log.final_sth] table")
        return params
    if frozen is False:
        raise ParameterProblem(f"{where}: frozen = false contradicts a final_sth")
    if not isinstance(final, dict):
        raise ParameterProblem(f"{where}: final_sth must be a table")
    try:
        sth = SignedTreeHeadV1(
            timestamp=_int(where, final["timestamp"]),
            tree_size=_int(where, final["tree_size"]),
            root_hash=base64.b64decode(str(final["root_hash"]), validate=True),
            signature=base64.b64decode(str(final["signature"]), validate=True),
        )
    except (KeyError, binascii.Error) as exc:
        raise ParameterProblem(f"{where}: final_sth is incomplete or not base64: {exc}") from exc
    return params.with_final_sth(sth, ring)


def _same_origin(left: str, right: str) -> bool:
    return left.rstrip("/") == right.rstrip("/")


def _int(where: str, value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ParameterProblem(f"{where}: {value!r} is not an integer")
    return value


def _optional_int(where: str, value: object) -> int | None:
    return None if value is None else _int(where, value)


def _optional_str(value: object) -> str | None:
    return None if value is None else str(value)
