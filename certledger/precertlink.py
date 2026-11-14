"""`cl.precert-link`: a final certificate related to the precert entries a log signed for it.

`entries.py` keeps a final certificate and its precertificate as two identities on purpose: their TBSCertificates
differ by exactly the SCT extension. That keeps the counts honest, but alone it leaves a host's certificate
counted twice and no embedded SCT joined to the precert entry it promises. This module adds the join as a
**relation** - a `PrecertLink` naming both sides - and never merges the two identities.

What the documents require, read through primarysource:

- **The reconstruction rule.** RFC6962§3.2¶9: the leaf's `tbs_certificate` is the precertificate's
  TBSCertificate "without the signature and the poison extension", and "it is also possible to reconstruct this
  TBSCertificate from the final certificate by extracting the TBSCertificate from it and deleting the SCT
  extension". `ctspy.certscan.tbs_without_sct` does that deletion by walking the DER, never by searching bytes.
- **The issuer key hash names the final issuer.** RFC6962§3.2¶8: `issuer_key_hash` is the SHA-256 of "the
  certificate issuer's public key ... needed to bind the issuer to the final certificate". RFC6962§3.2¶9: when a
  Precertificate Signing Certificate signed the precertificate, the logged TBSCertificate "also has its issuer
  changed to that of the CA that will issue the final certificate" and its Authority Key Identifier "changed to
  match the final issuer". So the reconstruction from the final certificate is already the PSC case's leaf, and
  the hash is over the final CA's key. A PSC (EKU 1.3.6.1.4.1.11129.2.4.4, RFC6962§3.1¶2) never issues a final
  certificate, so one offered as the issuer is refused here rather than hashed.
- **The SCTs in a certificate are for its precertificate.** RFC9162§7.1.2¶1: "All included SCTs and inclusion
  proofs MUST be for a precertificate that corresponds to this certificate". RFC9162§3.2¶3 states the v2
  correspondence (identical TBSCertificate apart from the Transparency Information extension); ctspy does not
  parse v2 leaves, so only v1 leaves are linked and a v2 leaf is counted as unreadable, never as "not a match".

**How a link is proven.** Both the signed `tbs_certificate` octets and the signed `issuer_key_hash` of a logged
precert leaf equal the reconstruction. The leaf octets are what the tree hashes (trust model I3: verify over
stored original bytes), so a link inherits whatever the leaf's inclusion proof establishes and nothing more. A
leaf whose TBS matches but whose issuer key hash does not is reported as `issuer_key_mismatch`, a finding and not
a link: the log signed this TBS under a different issuer key.

Inputs depend only on `log_id`, `index` and the raw `leaf` octets, which `EntryRecord` has carried since
b787797; any object with those three attributes will do (`LoggedLeaf`).
"""

from __future__ import annotations

import enum
import hashlib
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Protocol

from ctspy import certscan
from ctspy.entry import MerkleTreeLeaf, PrecertEntry
from ctspy.errors import CtspyError

__all__ = [
    "LinkProof",
    "LinkReport",
    "LoggedLeaf",
    "PrecertLink",
    "Reconstruction",
    "link_precerts",
    "reconstruct",
]


class LoggedLeaf(Protocol):
    """The stable part of an `EntryRecord`: which log, which index, and the leaf octets the tree hashes."""

    @property
    def log_id(self) -> bytes: ...

    @property
    def index(self) -> int: ...

    @property
    def leaf(self) -> bytes: ...


class LinkProof(enum.StrEnum):
    """How a link was established. One value today; a name so a later proof kind cannot be confused with it."""

    RECONSTRUCTED_TBS_AND_ISSUER_KEY = "reconstructed-tbs-and-issuer-key-hash"


@dataclass(frozen=True, slots=True)
class Reconstruction:
    """The `PreCert` a log signed for a final certificate (RFC6962§3.2¶5), or why it could not be rebuilt.

    `tbs_certificate` and `issuer_key_hash` are None exactly when `reason` is set. `had_sct_extension` is False
    for a final certificate with no embedded SCTs: its TBS comes back unchanged, which is still the right
    reconstruction when the SCTs were delivered another way.
    """

    tbs_certificate: bytes | None
    issuer_key_hash: bytes | None
    had_sct_extension: bool
    reason: str | None = None


@dataclass(frozen=True, slots=True)
class PrecertLink:
    """A relation between a final certificate and one precert entry. Neither identity is changed by it."""

    final_sha256: bytes
    log_id: bytes
    index: int
    leaf_sha256: bytes
    issuer_key_hash: bytes
    proof: LinkProof


@dataclass(frozen=True, slots=True)
class LinkReport:
    """Every precert entry the final certificate links to, the near misses, and what could not be read.

    `links` empty with `reason` None means no offered leaf is this certificate's precert - which says nothing
    about leaves that were not offered (absence needs corroboration; this is not an absence claim).
    """

    final_sha256: bytes
    reconstruction: Reconstruction
    links: tuple[PrecertLink, ...]
    issuer_key_mismatch: tuple[tuple[bytes, int], ...]
    unreadable_leaves: int
    reason: str | None


def reconstruct(final_der: bytes, issuer_der: bytes) -> Reconstruction:
    """Rebuild the logged `PreCert` from a final certificate and the CA that issued it (RFC6962§3.2¶8-9).

    Never raises for bad input: a certificate the DER walk cannot place, or an issuer that is a Precertificate
    Signing Certificate, gives a `Reconstruction` with `reason` set.
    """
    try:
        had_sct = certscan.embedded_sct_list(final_der) is not None
        tbs = certscan.tbs_without_sct(final_der)
    except CtspyError as failure:
        return Reconstruction(None, None, False, f"cannot rebuild the precert TBS: {failure}")
    try:
        purposes = certscan.extended_key_usage(issuer_der)
        spki = certscan.subject_public_key_info(issuer_der)
    except CtspyError as failure:
        return Reconstruction(None, None, had_sct, f"issuer certificate unreadable: {failure}")
    if purposes is not None and certscan.PRECERT_SIGNING_OID in purposes:
        return Reconstruction(
            None,
            None,
            had_sct,
            "the issuer offered is a Precertificate Signing Certificate, which never issues a final "
            "certificate; the logged issuer_key_hash is the final CA's key (RFC6962§3.2¶8-9)",
        )
    return Reconstruction(tbs, hashlib.sha256(spki).digest(), had_sct)


def link_precerts(final_der: bytes, issuer_der: bytes, leaves: Iterable[LoggedLeaf]) -> LinkReport:
    """Relate `final_der` to every offered precert leaf whose signed `PreCert` equals its reconstruction."""
    final_sha256 = hashlib.sha256(final_der).digest()
    rebuilt = reconstruct(final_der, issuer_der)
    if rebuilt.reason is not None:
        return LinkReport(final_sha256, rebuilt, (), (), 0, rebuilt.reason)
    links: list[PrecertLink] = []
    mismatched: list[tuple[bytes, int]] = []
    unreadable = 0
    for item in leaves:
        try:
            parsed = MerkleTreeLeaf.parse(item.leaf)
        except CtspyError:
            unreadable += 1
            continue
        signed = parsed.entry.entry
        if not isinstance(signed, PrecertEntry):
            continue
        if signed.tbs_certificate != rebuilt.tbs_certificate:
            continue
        if signed.issuer_key_hash != rebuilt.issuer_key_hash:
            mismatched.append((item.log_id, item.index))
            continue
        links.append(
            PrecertLink(
                final_sha256=final_sha256,
                log_id=item.log_id,
                index=item.index,
                leaf_sha256=parsed.leaf_hash(),
                issuer_key_hash=signed.issuer_key_hash,
                proof=LinkProof.RECONSTRUCTED_TBS_AND_ISSUER_KEY,
            )
        )
    return LinkReport(final_sha256, rebuilt, tuple(links), tuple(mismatched), unreadable, None)
