# certledger: specification map

Read through `rfclib` on 2026-11-13 (`info`, `errata`, and `read` of the sections named), and audited again on
2026-11-14 through the primarysource MCP tools (`rfc_info`, `rfc_read`, `rfc_errata`, `rfc_cite`, `itu_read`)
against every citation in the project's documents and docstrings. Statuses are the RFC Editor's, as the tools
report them. Nothing here is from memory; re-run `info` before relying on a row after a month. Rows that are not
RFCs say so and say where their text lives. Each `cite:` line below is the `rfc_cite(..., style="comment")`
output, whose `span sha256` lets a reader check that the cited text has not moved.

## RFCs

| Spec | Status | Updated or obsoleted by | Errata (rfclib) | Where certledger depends on it |
|---|---|---|---|---|
| RFC 9162 (CT 2.0) | EXPERIMENTAL, current | obsoletes RFC 6962 | 0 verified; 1 held for document update (eid 8670, section 2.1.3.2) | `heads.py`: sections 2.1.3.2 (inclusion), 2.1.4.2 (consistency), 4.10 (signed tree head); `walk.py`: section 5.6 (paragraph 7 partial response is a MUST, paragraph 8 per-request cap and sequential entries, paragraph 9 empty array under skew, paragraph 11 points at 2.1.2); `keys.py`: section 4.1 (log public key). Section 4.4 makes a v2 Log ID an **OID** (`opaque LogID<2..127>`), not a key hash: see "Spine corrections found on 2026-11-14" |
| RFC 6962 (CT 1.0) | EXPERIMENTAL, **OBSOLETE** | obsoleted by RFC 9162 | 1 verified (eid 3686, section 4.2); 2 reported (eid 4204 section 3.1, eid 4286 section 3) | the deployed wire format at logs today is v1: `entries.py` (MerkleTreeLeaf, section 3.4; section 3.2 paragraph 9 for precertificates; section 4.6 paragraphs 8-9 for `extra_data` and entries a client cannot read); `keys.py`: section 3.2 paragraph 7 (the v1 `key_id` is SHA-256 over the DER SPKI); `endpoint.py`: section 3.3 (SCTs embedded as an X.509v3 extension); `tools/corpus.py`: sections 4.4 (`consistency`) and 4.5 (`get-proof-by-hash`). Section 4.7 defines `get-roots`, the v1 counterpart of 9162's `get-anchors` |
| RFC 5280 | PROPOSED STANDARD, current | updated by RFC 6818, 9549 (which obsoletes 8399), 9598 (which obsoletes 8398), 9608, 9618, 9925, 10007. RFC 8398 and 8399 still appear in the updated-by list but are themselves OBSOLETE | 6 verified, none on sections 4.1, 4.2.1.6 or 4.2.1.9; 2 held for document update on 4.2.1.6 (eid 3466, 5876), neither about dNSName | `entries.py`: certificate structure, basicConstraints (4.2.1.9 paragraph 7, `cA BOOLEAN DEFAULT FALSE`; paragraph 2 for an absent extension); `names.py`: subjectAltName dNSName (4.2.1.6 paragraph 6). RFC 9549 changes 4.2.1.10, 7.2, 7.3 and 7.5, not 4.2.1.6 |
| RFC 9525 (service identity) | PROPOSED STANDARD, current | obsoletes RFC 6125 | 0 verified; 1 held for document update (eid 8173, section 6.1.2, editorial) | `names.py`: section 6.3 (paragraph 5: one `*`, only as the whole left-most label; paragraph 6: otherwise the presented identifier is invalid and MUST be ignored; paragraph 7: matches exactly one label) |
| RFC 6698 (TLSA) | PROPOSED STANDARD, current | updated by RFC 7218 (acronyms for the three fields), 7671, 8749 (DLV to Historic) | 0 verified; 1 on file (eid 3594, rejected) | `dane.py` (`cl.tlsa-match`, built 2026-11-13): sections 2.1 (record, code points) and 4.1 (paragraph 7 unusable associations, paragraph 9 zero-usable versus no-match); `danegate.py`: section 4.1 paragraphs 2-5 (DNSSEC state is the gate). The record type itself is section 2, its type code (52) section 7.1; section 3 is the TLSA owner-name construction |
| RFC 7671 (DANE operational guidance) | PROPOSED STANDARD, current | updates RFC 6698 | none (as of 2026-10-29) | `dane.py`: section 9 (paragraph 3 a configurable default order by strength, paragraph 4 unusable records discarded first, then Full(0) plus the strongest digest per usage and selector; the paragraph 5 example prefers SHA2-512 over SHA2-256), section 5.1 (paragraph 2 names, paragraph 4 expiry: not checked for DANE-EE), section 5.2.2 paragraph 2 (the sender's certificate comes first, quoted from RFC 5246, now obsolete), section 4 (paragraph 2: all four usages together is NOT RECOMMENDED: a policy for the caller), section 5.2 paragraph 1 ("2 0 0" records), section 5.2 paragraph 5 (DANE-TA names, citing RFC 6125, now obsoleted by RFC 9525), section 5.2.3 paragraph 10 (`topmost_signed_by`, `cl.dane-topmost-signed-by`; the RECOMMENDED fallback is conditioned on "the rest of the chain passes validation, including leaf certificate name checks") |
| RFC 7218, RFC 8749 | PROPOSED STANDARD, current | each updates RFC 6698 (8749 also updates RFC 6840) | none | `danegate.py` cites RFC 8749 section 4.1.2.1 paragraph 3 (DLV excluded from the DNSSEC "certificates" of RFC 6698); RFC 7218 not read in full, and no certledger row depends on it |
| RFC 9846 (TLS 1.3) | PROPOSED STANDARD, current (2026-07) | obsoletes RFC 8446, 5246, 5077, 6961, 7627, 8422; updates 5705, 6066 | 1 verified (eid 9040, Appendix E.2); 4 reported; none on section 4.5.1 | `docs/host-chain-1.md`, `cl.host-chain-schema`: section 4.5.1 paragraph 7 (the sender's certificate MUST come first; each following one SHOULD certify the one before). In RFC 8446 this text was section 4.4.2; cite 9846 |
| RFC 8446 (TLS 1.3, first edition) | PROPOSED STANDARD, **OBSOLETE** | obsoleted by RFC 9846 | 16 verified | not cited; listed so nobody cites it for peer order |
| RFC 5246 (TLS 1.2) | PROPOSED STANDARD, **OBSOLETE** | obsoleted by RFC 8446 and RFC 9846 | 10 verified | not cited directly; RFC 7671 section 5.2.2 paragraph 2 quotes its section 7.4.2 ("Each following certificate MUST directly certify"), which RFC 9846 section 4.5.1 relaxes to SHOULD |
| RFC 6125 | PROPOSED STANDARD, **OBSOLETE** | obsoleted by RFC 9525 | 1 verified | not cited; RFC 7671 section 5.2 paragraph 5 refers to it for reference identifiers, and certledger uses RFC 9525 instead |
| RFC 4035 (DNSSEC protocol) | PROPOSED STANDARD, current | updated by RFC 4470, 6014, 6840, 8198, 9077, 9520, 9824 | 2 verified, none on section 4.3 | `danegate.py`: section 4.3 paragraphs 2-5 (secure, insecure, bogus, indeterminate) |
| RFC 7673 (DANE with SRV), RFC 9250 (DNS over QUIC) | PROPOSED STANDARD, current | none | 7673 none; 9250 1 verified (eid 7883, section 7.5: SHOULD becomes MUST for padding) | `TRUST-MODEL.md` L2 and L3 only; no code depends on them |
| RFC 8659 (CAA) | PROPOSED STANDARD, current | obsoletes RFC 6844 | 1 verified | not consumed here; namespy owns CAA. Listed because pkgtrust's host measurement joins CT history to it |

### Checkable citations (2026-11-14)

```
# RFC 9162§2.1.3.2¶2 "Verifying an Inclusion Proof" lines 442-471 — Certificate Transparency Version 2.0 (2021-12, EXPERIMENTAL, current)
# https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.3.2-2 | errata: 0 verified (eid 8670, Held for Document Update Editorial, section 2.1.3.2), read 2026-11-21 | span sha256:9965ec7a7ad72d76
# RFC 9162 §2.1.4.2 "Verifying Consistency between Two Tree Heads" — Certificate Transparency Version 2.0 (2021-12, EXPERIMENTAL, current)
# https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.4.2 | errata: 0 verified (eid 8670, Held for Document Update Editorial, section 2.1.3.2, on its own section and not on the cited section), read 2026-11-21 | span sha256:bd6b93ba31f749c2
# RFC 9162§4.4¶1 "Log ID" lines 939-951 — Certificate Transparency Version 2.0 (2021-12, EXPERIMENTAL, current)
# https://www.rfc-editor.org/rfc/rfc9162.html#section-4.4-1 | errata: 0 verified (eid 8670, Held for Document Update Editorial, section 2.1.3.2, on its own section and not on the cited section), read 2026-11-21 | span sha256:d18d1435f6cbc3a6
# RFC 9162§5.6¶9 "Retrieve Entries and STH from Log" lines 1664-1666 — Certificate Transparency Version 2.0 (2021-12, EXPERIMENTAL, current)
# https://www.rfc-editor.org/rfc/rfc9162.html#section-5.6-9 | errata: 0 verified (eid 8670, Held for Document Update Editorial, section 2.1.3.2, on its own section and not on the cited section), read 2026-11-21 | span sha256:3d9e3102f22def09
# RFC 6962§3.2¶7 "Structure of the Signed Certificate Timestamp" lines 655-656 — Certificate Transparency (2013-06, EXPERIMENTAL, OBSOLETE by RFC9162)
# https://www.rfc-editor.org/rfc/rfc6962.html#section-3.2 | errata: eid 3686, Verified Technical, section 4.2, on its own section and not on the cited section, read 2026-11-21 | span sha256:5dd8db567e0cc380
# RFC 6962§4.6¶9 "Retrieve Entries from Log" lines 1111-1118 — Certificate Transparency (2013-06, EXPERIMENTAL, OBSOLETE by RFC9162)
# https://www.rfc-editor.org/rfc/rfc6962.html#section-4.6 | errata: eid 3686, Verified Technical, section 4.2, on its own section and not on the cited section, read 2026-11-21 | span sha256:e7704fa59fd75b52
# RFC 6962§4.7¶1 "Retrieve Accepted Root Certificates" lines 1149-1149 — Certificate Transparency (2013-06, EXPERIMENTAL, OBSOLETE by RFC9162)
# https://www.rfc-editor.org/rfc/rfc6962.html#section-4.7 | errata: eid 3686, Verified Technical, section 4.2, on its own section and not on the cited section, read 2026-11-21 | span sha256:2ec8d06b2e603eb2
# RFC 5280§4.2.1.9¶7 "Basic Constraints" lines 2239-2241 — Internet X.509 Public Key Infrastructure Certificate and Certificate Revocation List (CRL) Profile (2008-05, PROPOSED STANDARD, current)
# https://www.rfc-editor.org/rfc/rfc5280.html#section-4.2.1.9 | errata: eid 3579, Verified Editorial, section 4.2.1.4; eid 5802, Verified Technical, section 4.2.1.12; eid 5938, Verified Technical, section 6.1; eid 6414, Verified Technical, section 4.2.1.12; eid 7658, Verified Editorial, section 7.1; eid 7661, Verified Technical, section 3.5; each on its own section and not on the cited section, read 2026-11-21 | span sha256:53a049e0f2d1dfd4
# RFC 9525§6.3¶5 "Matching the DNS Domain Name Portion" lines 837-840 — Service Identity in TLS (2023-11, PROPOSED STANDARD, current)
# https://www.rfc-editor.org/rfc/rfc9525.html#section-6.3-5 | errata: 0 verified (eid 8173, Held for Document Update Editorial, section 6.1.2, on its own section and not on the cited section), read 2026-11-21 | span sha256:59d5c0235e04f7e6
# RFC 6698§2¶2 "The TLSA Resource Record" lines 356-356 — The DNS-Based Authentication of Named Entities (DANE) Transport Layer Security (TLS) Protocol: TLSA (2012-08, PROPOSED STANDARD, current)
# https://www.rfc-editor.org/rfc/rfc6698.html#section-2 | errata: 0 verified (eid 3594, Rejected Technical, section 2.1.1), read 2026-11-21 | span sha256:78859b6e0ad222a0
# RFC 7671§5.2¶5 "Certificate Usage DANE-TA(2)" lines 657-662 — The DNS-Based Authentication of Named Entities (DANE) Protocol: Updates and Operational Guidance (2015-10, PROPOSED STANDARD, current)
# https://www.rfc-editor.org/rfc/rfc7671.html#section-5.2 | errata: none (as of 2026-10-29) | span sha256:2a0fdc1f7b2410a1
# RFC 7671§5.2.2¶2 "Trust Anchor Digests and Server Certificate Chain" lines 710-716 — The DNS-Based Authentication of Named Entities (DANE) Protocol: Updates and Operational Guidance (2015-10, PROPOSED STANDARD, current)
# https://www.rfc-editor.org/rfc/rfc7671.html#section-5.2.2 | errata: none (as of 2026-10-29) | span sha256:db7dc1039bf11130
# RFC 7671§5.2.3¶10 "Trust Anchor Public Keys" lines 805-811 — The DNS-Based Authentication of Named Entities (DANE) Protocol: Updates and Operational Guidance (2015-10, PROPOSED STANDARD, current)
# https://www.rfc-editor.org/rfc/rfc7671.html#section-5.2.3 | errata: none (as of 2026-10-29) | span sha256:2380bbb4a1ac4b1d
# RFC 9846§4.5.1¶7 "Certificate" lines 2846-2856 — The Transport Layer Security (TLS) Protocol Version 1.3 (2026-07, PROPOSED STANDARD, current)
# https://www.rfc-editor.org/rfc/rfc9846.html#section-4.5.1-7 | errata: eid 9040, Verified Technical, section E.2, on its own section and not on the cited section, read 2026-11-21 | span sha256:affc65981196e1c9
cite: Rec. ITU-T X.680 (02/2021) §41.4
```

Paragraph numbers are the tools' (`¶n` counts each list item as its own paragraph, so RFC 7671 section 5.2.3
paragraph 10 is the tenth block after counting the four numbered items of the trust-anchor definition).

## Errata that bind code in this repository

- **RFC 6962 eid 3686 (verified, section 4.2 add-pre-chain).** Of the certificates in a precertificate chain only
  the first may be a precertificate. ctspy refuses a poisoned later element in `parse_extra_data`; certledger
  inherits that and takes a precert's issuer from the leaf's `issuer_key_hash`, never from `chain[0]`.
- **RFC 9162 eid 8670 (held for document update, section 2.1.3.2).** Step 4.b.ii says to shift "until either
  LSB(fn) is set or fn is 0"; the submitter notes the even case occurs only with fn == sn > 0, so the loop ends
  with fn odd. Not a behaviour change, but `HeadStore.verify_inclusion` implements this step and needs an
  exhaustive test over small trees: row `cl.inclusion-erratum`. Held errata are not authoritative; the row
  tests the behaviour, it does not adopt the erratum's wording.

- **RFC 6698 eid 3594 (rejected, section 2.1.1).** A proposal to change usage 2's wording; rejected as overtaken by events. Not applied, and `dane.py` follows the text as published plus RFC 7671.

Errata checked on 2026-11-14 that bind nothing here, recorded so the next audit does not re-open them:

- RFC 6962 eid 4204 (reported, section 3.1, `precertificate_chain` wording) and eid 4286 (reported, section 3,
  SCTs for precertificates): reported, not authoritative, and neither changes what `entries.py` reads.
- RFC 5280 eid 3466 and eid 5876 (held for document update, section 4.2.1.6): wording of "subjectAltName
  extensions" and of iPAddress storage. Neither touches dNSName, which is all `names.py` reads.
- RFC 9525 eid 8173 (held for document update, section 6.1.2): an example number. Not section 6.3.
- RFC 9846 eid 9040 (verified, Appendix E.2): version negotiation below TLS 1.2. Not section 4.5.1.

## Not RFCs

| Spec | Why it is here | Source |
|---|---|---|
| Static CT API (tile logs) | row `cl.static-tiles`; RFC 9162 has no tile section | C2SP, outside rfclib. Record the edition by hash when the reader is written |
| X.680 Table 10 (PrintableString alphabet) | why a strict DER reader refuses `&`; see `cl.ber-read` | ITU-T X.680 (02/2021) clause 41.4, read through `itu_read` 2026-11-14 (`cite: Rec. ITU-T X.680 (02/2021) §41.4`): the table lists letters, digits, space and `' ( ) + , - . / : = ?`, and no `&`. In force; asn1core enforces it (`dk.printable-charset`) |
| Chrome CT log list and its acceptable-use policy | licensing gate `cl.aup-review` | not in rfclib; legal review, see `AGENTS.md` |

## Spine corrections found on 2026-11-13

1. The roadmap named no RFC 5280 section for the `cA` detection; it now cites 4.2.1.9 and reads the structure.
2. RFC 6962 erratum 3686 and RFC 9162 erratum 8670 were untracked; both are above.
3. RFC 7671 was named only as "updated by" on `cl.dane`; it is the document the matching rules come from.
4. RFC 5280 has nine updating documents, none cited. RFC 9925 (unsigned certificates) matters if a certificate
   with a placeholder signature algorithm ever appears in a log; RFC 10007 matters only if revocation is
   consumed. Neither changes a current row.

## Spine corrections found on 2026-11-14

Corrected in this file: the RFC 5280 updated-by list now says RFC 8398 and 8399 are obsolete (by 9598 and 9549);
the RFC 6962 errata are named by eid; RFC 9846, 4035, 7673 and 9250, cited elsewhere in the project, have rows;
the obsolete RFC 8446, 5246 and 6125 are listed because certledger's sources quote or point at them.

Found outside this file and not yet applied (each file has its own owner):

1. `certledger/keys.py` lines 3, 15 and 165 attribute "the log ID is SHA-256 over the DER SPKI" to RFC 9162
   section 4.4. That section makes a v2 Log ID an OID (`opaque LogID<2..127>`); the SHA-256 `key_id` is RFC 6962
   section 3.2 paragraph 7, the v1 definition that the Chrome log list's `log_id` follows. The same confusion
   reaches code: `verify_sth` compares a `SignedTreeHeadV2.log_id` (an OID, RFC 9162 section 4.10 paragraph 4)
   with the pin's 32-byte hash, which can never be equal for a conforming v2 log.
2. `TRUST-MODEL.md` L0 cites RFC 9162 section 2.1.1 for the consistency proof; 2.1.1 is the tree definition.
   The proof is section 2.1.4 (verification in 2.1.4.2), as ROADMAP.md's 2026-11-07 correction already found.
3. `HARVEST-PLAN.md` says twice that RFC 6962 has no anchors message; RFC 6962 section 4.7 defines
   `GET .../ct/v1/get-roots`. Its list of RFC 9162 section 5 messages also omits section 5.5.
4. `ROADMAP.md` (the `namespy` paragraph) cites RFC 6698 section 3 for TLSA as a record type; that is section 2,
   with type code 52 in section 7.1.
5. On 2026-11-19, the `TRUST-MODEL.md` section 11 bullet ("Not yet verified") says RFC 7671 and RFC 8749 are
   read and cited, RFC 7218 is not read in full, and eid 3594 is rejected. RFC 7218 is PROPOSED STANDARD
   and current.
