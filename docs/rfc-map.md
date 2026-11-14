# certledger: specification map

Read through `rfclib` on 2026-11-13 (`info`, `errata`, and `read` of the sections named). Statuses are the RFC
Editor's, as rfclib reports them. Nothing here is from memory; re-run `info` before relying on a row after a
month. Rows that are not RFCs say so and say where their text lives.

## RFCs

| Spec | Status | Updated or obsoleted by | Errata (rfclib) | Where certledger depends on it |
|---|---|---|---|---|
| RFC 9162 (CT 2.0) | EXPERIMENTAL, current | obsoletes RFC 6962 | 0 verified; 1 held for document update | `heads.py`: sections 2.1.3.2 (inclusion), 2.1.4.2 (consistency), 4.10 (signed tree head); `walk.py`: section 5.6 (get-entries, partial responses, empty array under skew); `keys.py`: section 4.1 (log public key) |
| RFC 6962 (CT 1.0) | EXPERIMENTAL, **OBSOLETE** | obsoleted by RFC 9162 | 1 verified (eid 3686); 2 reported | the deployed wire format at logs today is v1: `entries.py` (MerkleTreeLeaf, section 3.2 paragraph 9 for precertificates, section 4.6 for entries a client cannot read) |
| RFC 5280 | PROPOSED STANDARD, current | updated by RFC 10007, 6818, 8398, 8399, 9549, 9598, 9608, 9618, 9925 | 6 verified, none on sections 4.1, 4.2.1.6 or 4.2.1.9 | `entries.py`: certificate structure, basicConstraints (4.2.1.9, `cA` is `DEFAULT FALSE`); `names.py`: subjectAltName dNSName (4.2.1.6) |
| RFC 9525 (service identity) | PROPOSED STANDARD, current | obsoletes RFC 6125 | 0 verified; 1 on file | `names.py`: section 6.3 (wildcard only as the whole left-most label, one `*`, matches exactly one label, otherwise the presented identifier is invalid and ignored) |
| RFC 6698 (TLSA) | PROPOSED STANDARD, current | updated by RFC 7218 (acronyms for the three fields), 7671, 8749 (DLV to Historic) | 0 verified; 1 on file (eid 3594, rejected) | `dane.py` (`cl.tlsa-match`, built 2026-11-13): sections 2.1 (record, code points) and 4.1 (usable associations, zero-usable versus no-match). `cl.dane` itself is not built. Section 4.1 paragraphs 2-5 make DNSSEC state the gate, which `dane.py` does not see |
| RFC 7671 (DANE operational guidance) | PROPOSED STANDARD, current | updates RFC 6698 | none (as of 2026-10-29) | `dane.py`: section 9 (digest algorithm agility, default strength SHA-512 then SHA-256, unusable records discarded first), section 5.1 (DANE-EE: name and expiry not checked), section 5.2.2 (the sender's certificate comes first), section 4 (all four usages together is NOT RECOMMENDED: a policy for the caller), section 5.2.3 paragraph 10 (`topmost_signed_by`, `cl.dane-topmost-signed-by`, read from the rfclib mirror 2026-11-13) |
| RFC 7218, RFC 8749 | PROPOSED STANDARD, current | each updates RFC 6698 | none | `info` read 2026-11-13; not read in full, and no certledger row depends on them |
| RFC 8659 (CAA) | PROPOSED STANDARD, current | obsoletes RFC 6844 | 1 verified | not consumed here; namespy owns CAA. Listed because pkgtrust's host measurement joins CT history to it |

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

## Not RFCs

| Spec | Why it is here | Source |
|---|---|---|
| Static CT API (tile logs) | row `cl.static-tiles`; RFC 9162 has no tile section | C2SP, outside rfclib. Record the edition by hash when the reader is written |
| X.680 Table 10 (PrintableString alphabet) | why a strict DER reader refuses `&`; see `cl.ber-read` | ITU-T X.680 through asn1core (`dk.printable-charset`) |
| Chrome CT log list and its acceptable-use policy | licensing gate `cl.aup-review` | not in rfclib; legal review, see `AGENTS.md` |

## Spine corrections found on 2026-11-13

1. The roadmap named no RFC 5280 section for the `cA` detection; it now cites 4.2.1.9 and reads the structure.
2. RFC 6962 erratum 3686 and RFC 9162 erratum 8670 were untracked; both are above.
3. RFC 7671 was named only as "updated by" on `cl.dane`; it is the document the matching rules come from.
4. RFC 5280 has nine updating documents, none cited. RFC 9925 (unsigned certificates) matters if a certificate
   with a placeholder signature algorithm ever appears in a log; RFC 10007 matters only if revocation is
   consumed. Neither changes a current row.
