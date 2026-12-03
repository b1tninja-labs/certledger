# certledger roadmap

This is the obligation-level plan for the service described in `TRUST-MODEL.md`. The
trust model decides *why* each row exists and which adversary it closes; this table is
what gets worked on. The rule inherited from the rest of the portfolio applies: a row
moves to done only when the named test exists and passes.

Position: **Tier 1**, wave 1 onwards. Depends on `asn1core` for byte-faithful DER
handling and `ctspy` for the CT data structures; consumes `namespy` for resolution
rather than writing a resolver.

## Obligations

**Read this before citing a specification here.** RFC 6962 is **Obsolete** (it was
Experimental, published 2013-06, and carries one verified erratum). The current document
is **RFC 9162, Certificate Transparency Version 2.0**, published 2021-12, which obsoletes
it - and 9162 is itself **Experimental**, not a Standard, with one erratum on file. The
protocol this service depends on was never standardised by the IETF, which is a property
of the design space rather than a footnote: the deployed wire format at logs today is
version 1, and version 2 carries signed tree heads as a `TransItem` (RFC 9162 sections 4.5 and
4.10) and changes the TLS extension (section 6.5). Cite 9162 as the authority and 6962 only when
naming what a v1 log actually sends. Verify against the record rather than memory: `info('RFC9162')`,
`errata('RFC9162')`, `read('RFC9162', view='normative')`.

| Id | Spec | Status | Where | Evidence | Milestone |
|---|---|---|---|---|---|
| `cl.ambient-trust` | Model I1 | [x] | `certledger/anchors.py`, `certledger/context.py`, `certledger/path.py` | `tests/test_ambient_trust.py::test_environment_is_ignored` | phase 0 |
| `cl.peer-assert` | Model L1 | [x] | `certledger/transport.py`, `certledger/path.py` | `tests/test_peer_assertion.py::test_peer_address_is_asserted` | phase 0 |
| `cl.der-fidelity` | Model I3 | [x] | `certledger/der.py` | `tests/test_der_fidelity.py::test_signature_uses_stored_bytes` | phase 0 |
| `cl.key-pins` | RFC 9162 section 4.1 (the Public Key log parameter) | [x] | `certledger/keys.py` | `tests/test_key_pins.py::test_unknown_key_is_rejected` | phase 1 |
| `cl.sth-verify` | RFC 9162 section 4.10; v1 head: 6962 section 3.5, obsolete | [x] | `certledger/keys.py` (`verify_sth`), `certledger/heads.py` | `tests/test_tree_heads.py::test_sth_signature_round_trip` | phase 1 |
| `cl.monotonic` | Model I4; RFC 9162 section 2.1.4 | [x] | `certledger/heads.py` | `tests/test_tree_heads.py::test_smaller_tree_is_rejected` | phase 1 |
| `cl.consistency` | RFC 9162 section 2.1.4.2 | [x] | `certledger/heads.py` | `tests/test_tree_heads.py::test_mstc_rejects_bad_proof` | phase 1 |
| `cl.inclusion` | RFC 9162 section 2.1.3.2 | [x] | `certledger/heads.py` (`HeadStore.verify_inclusion`) | `tests/test_tree_heads.py::test_mth_and_audit_path`, and a production path bound to an accepted head in `tests/test_entries.py::test_a_peer_entry_is_proved_into_its_own_log_by_an_audit_path` | phase 1 |
| `cl.receipts` | Model I6 | [x] | `certledger/receipt.py` | `tests/test_tree_heads.py::test_every_object_has_a_receipt` | phase 1 |
| `cl.dedupe` | RFC 6962 section 2.1 | [x] | `certledger/entries.py` | `tests/test_entries.py::test_entry_count_differs_from_cert_count` | phase 2 |
| `cl.walk-budget` | Model I5, section 8 | [x] | `certledger/walk.py` | `tests/test_walk.py::test_gap_is_recorded_as_unreachable` | phase 2 |
| `cl.cag-graph` | Model section 10, phase 2 ("CA-layer graph"; exit test "CA-graph counts reconcile") | [x] | `certledger/cag.py` | `tests/test_ca_graph.py::test_ca_layer_reconciles_with_tree_size` | phase 2 |
| `cl.multi-path` | Model I7; PLAN.md "Paths as a first-class interface" | [part] | `fanout.classify` in `certledger/fanout.py` (`fan_out` runs one request over N injected paths; `classify` separates AGREE, REFUSED_ON_ALL, ANSWERED_DIFFERENTLY and PARTIAL, counts witnesses by class, vantage label and AS, and `FanoutResult.observe` feeds `states.assess`, so `supports_absence` is states.py's own rule) | `tests/test_fanout.py::test_absence_needs_two_path_classes`, and one test per classification, per uncountable-receipt case, and for one class or one AS being one witness. **Unproven, and not provable by a test:** that two configured paths are really independent networks (different resolver, uplink and filtering); the tests inject distinct `TrustClass` labels. Still open: a configured second vantage run live, and PLAN.md's rule that one completeness path never touches the local network | phase 4 |
| `cl.states` | Model section 8 | [x] | `certledger/states.py` | `tests/test_states.py::test_divergent_is_not_publishable` | phase 3 |
| `cl.keyproof-consume` | keyproof PLAN, ladder rung 1 | [ ] | `certledger/denylist.py` (planned) | `tests/test_denylist.py::test_chain_with_listed_spki_is_flagged` (to be written) | keyproof rung 1 |
| `cl.dane` | RFC 6698 as updated (by RFC 7218, 7671 and 8749) | [part] | `certledger/danegate.py`, `danepath.py`, `danenames.py`, `dnssecbind.py` (offline: `cl.dane-gate`, `cl.dane-ta-full-absent`, `cl.dane-ta-path`, `cl.dane-reference-ids`, `cl.dnssec-bind`) | `tests/test_dane.py::test_impostor_endpoint_is_unauthenticated` and the rows named. Still open: the live DNSSEC-validated TLSA lookup from `namespy` wired into an observation (namespy is not on certledger's path yet), and the DNSSEC root trust-anchor decision | phase 3 |
| `cl.self-transparency` | Model I9 | [part] | `checkpoints.compare_with_mirror` in `certledger/checkpoints.py`: an append-only RFC 9162 tree of what we publish (`OwnLog`), checkpoints in C2SP signed-note format signed by an injected Ed25519 signer, a monotonic `OwnCheckpointStore`, and the mirror diff (agree, lagging, rolled back, split view). Built as code with injected mirrors: nothing is served or published | `tests/test_checkpoints.py::test_our_checkpoint_is_mirrored`, `tests/test_checkpoints.py::test_a_locally_tampered_checkpoint_is_caught_by_the_mirror`, `tests/test_checkpoints.py::test_a_lagging_mirror_is_not_an_alarm`, `tests/test_checkpoints.py::test_a_signed_checkpoint_with_a_wrong_key_is_refused`, `tests/test_checkpoints.py::test_a_mirror_ahead_of_our_record_means_we_were_rolled_back`, `tests/test_checkpoints.py::test_an_empty_tree_is_a_prefix_of_anything`, `tests/test_checkpoints.py::test_the_store_is_monotonic_and_growth_needs_a_proof`, `tests/test_checkpoints.py::test_a_checkpoint_for_another_origin_is_refused`, `tests/test_checkpoints.py::test_an_empty_store_cannot_be_a_mirror`. Still open: somewhere to publish and an independent mirror operator (infrastructure, the owner's), and the owner's decision on whether the tree should hold more than published items | phase 4 |
| `cl.aup-review` | Chrome log-list AUP; root-program terms of use (PORTFOLIO.md section 9 items 2 and 9) | [ ] | docs (no review recorded yet) | a legal sign-off recorded with who read it and the date | **Waiting on the owner to get a lawyer's reading. No agent and no test can close this row.** There are two questions: (a) under the Chrome log-list acceptable-use policy, what certledger may fetch, retain and republish (driving CT enforcement in non-Chrome clients is already out); (b) under the root-program terms (Mozilla, Microsoft, Apple, Google, Oracle), whether trustatlas may retain raw DER and redistribute bundles. **Waiting on this row:** in certledger, the first public release and the fetch layer's retention behaviour; in trustatlas, `ta.publish_bundles`, the raw-payload retention that `ta.provenance_gate` implies, and key-level joins in `ta.join_programs`. Until the row closes, trustatlas keeps hashes and counts only. Whether a *published* `certledger.host-chain/1`, which retains the DER that hosts presented, falls under the review is for the reviewer to say. No such artifact is published today, and the offline code does not wait on the review | before first public release |
| `cl.claims-discipline` | Model section 9 | [ ] | docs, UI | copy review: no "all certificates" claim | before first public release |
| `cl.ber-read` | RFC 5280 section 4 (certificates as logged); X.680 Table 10 through asn1core | [x] | `certledger/entries.py` | `tests/test_entries.py::test_a_logged_certificate_with_ampersand_in_a_printablestring_is_stored`, `test_strict_certificates_stay_strict`, `test_garbage_certificate_is_opaque_not_an_exception` | phase 2 repair |
| `cl.ca-flag` | RFC 5280 section 4.2.1.9 | [x] | `certledger/entries.py` (`_basic_constraints_ca`) | `tests/test_entries.py::test_the_basic_constraints_flag_is_read_as_a_structure` | phase 2 repair |
| `cl.names` | RFC 5280 section 4.2.1.6; RFC 9525 section 6.3 | [x] | `certledger/names.py` | `tests/test_names.py::test_wildcard_matches_exactly_one_left_label` | phase 2 |
| `cl.host-evidence` | pkgtrust `pkgtrust.hosts/1` in, `certledger.host-evidence/2` out (was `/1` until `cl.host-evidence-issuer-label`); Model section 8 | [x] | `certledger/hostevidence.py`, `tools/host_evidence.py` | `tests/test_host_evidence.py::test_an_unwalked_store_answers_not_walked_never_absent` | phase 3 (contract only; see `cl.host-evidence-live`) |
| `cl.rfc-map` | docs | [x] | `docs/rfc-map.md` | the file itself; statuses read through rfclib on 2026-11-13 (no test: a document row) | phase 2 |
| `cl.host-evidence-live` | as `cl.host-evidence`, over a populated store: a complete, a partial and no walk each answer a named host with the coverage that walk earns, and `unfetched_ranges` is derived from the store (a `run(start=n)` pass records no gap for the prefix it skipped) | [x] | `hostevidence.evidence` in `certledger/hostevidence.py` | `tests/test_host_evidence_live.py::test_a_walked_store_answers_a_named_host_with_a_coverage_state_other_than_not_walked`; partial, resumed-start and no-walk cases in the same file. A complete single-path walk answers `complete-single-path` with `may_claim_absent` false (coverage.py's stricter two-path-class rule, not `WalkReport.may_claim_absent`) | needs no `cl.fetch`: the store is populated by the existing `LogWalk` |
| `cl.fetch` | Model I1, I2, section 8; RFC 6962 `get-sth` and `get-sth-consistency` (wire; section 4.4 for the latter as audited, `get-sth`'s number not yet re-read because primarysource's RFC library was empty) and RFC 9162 section 2.1.4.2 (verification, via ctspy) | [part] | `fetch.fetch_log` in `certledger/fetch.py`: one pass over one v1 log through an injected fetcher (pin lookup before any request, `verify_sth`, `HeadStore.accept` with a fetched consistency proof, `LogWalk` resumed from the held prefix; every failure class a `FetchReport` value with receipts) | `tests/test_fetch.py::test_a_run_over_a_pinned_key_fills_the_store`, `tests/test_fetch.py::test_an_unpinned_origin_is_refused_with_no_request`, `tests/test_fetch.py::test_a_forged_signature_is_refused_before_any_entry`, `tests/test_fetch.py::test_a_smaller_head_is_an_incident_and_requests_nothing_more`, `tests/test_fetch.py::test_growth_with_a_bad_consistency_proof_is_an_incident`, `tests/test_fetch.py::test_a_budget_stop_is_incomplete_and_never_absent`, `tests/test_fetch.py::test_a_second_pass_resumes_and_completes`, `tests/test_fetch.py::test_growth_with_a_good_proof_resumes_from_the_held_range`, `tests/test_fetch.py::test_unreachable_and_malformed_heads_are_values`. Offline only. Still open: the shipped `keys/pins.toml` is still empty, so a real run refuses every log until the owner pins keys and decides the anchors; static/tiled logs are a separate row (`ctspy.tilewatch`), v2 STHs are not fetched, and a prior head of size 0 cannot be grown (ctspy requires `0 < first`) | blocked on the anchor and key-pin decision for a live run |
| `cl.tls-observe` | peer-asserted capture of the chain a host presents; RFC 6962 section 3.3 (SCTs in a certificate: the X.509 channel only, of the three the section names; `cl.sct-channels`); artifact `certledger.host-chain/1` | [x] | `certledger/endpoint.py` (beside `transport.py`: PORTFOLIO.md section 9 item 15 put chain capture in certledger's transport layer) | `tests/test_tls_observe.py::test_the_presented_chain_carries_the_peer_assertion`; offline only, against loopback listeners; one handshake per host per run pinned by `test_one_handshake_per_host_per_run` | 2026-11-13; no live run (`cl.tls-observe-live`) |
| `cl.tls-observe-live` | PORTFOLIO.md section 9 item 15: one TLS handshake per host per run, no scanning beyond that | [ ] | `certledger/endpoint.py` (`ObservationRun`), a driver under `tools/` (not written) | the owner's first live run over pkgtrust's host list: `validate` returns no problems and the artifact is handed to trustatlas's `ta.host_chain_in` (to be written) | the owner decides when, from which vantage and over which host list. The schema name `certledger.host-chain/1` and the sixth status `limit` are already recorded as ratified in PORTFOLIO.md section 9 item 15 ("Transparency and endpoints, round 2", 2026-11-13); the schema is `docs/host-chain-1.md` (`cl.host-chain-schema`) |
| `cl.static-tiles` | static-CT-API (C2SP, not an RFC) at commit `09f3e519fe79bcbdccadcf821182e3b488a14d71`, read by `ctspy.tiles` (tile files hashed `951b7c96...`, `e7173ca6...`) | [x] | `certledger/tiles.py` (`record_from_tile_leaf`) | `tests/test_tiles.py::test_a_tile_leaf_is_stored_with_its_original_bytes` (real certificates from the Nimbus2027 corpus in an invented tile wrapping; no production tile is checked in) | done 2026-11-13 |
| `cl.static-tiles-live` | static-CT-API; a real data tile of a production tiled log read through `ctspy.tiles` and stored | [ ] | `tools/` (not written) | `tests/test_tiles.py::test_a_production_tile_is_stored` (to be written; needs the owner to name the log and approve one GET per tile) | after the vantage decision. A budget-capped first backfill of a large tiled log also waits on ctspy's chunked tile resume: `tilewatch.watch_tiles(max_tiles=)` (ctspy 7bd9e81) can only refuse or proceed, because tlog-tiles has no consistency proof for an intermediate size. v1 logs resume through `monitor.watch(max_entries=)`. Since ctspy 578d183, `watch_tiles(historical_checkpoint=)` backfills a tiled log in capped hops between checkpoints certledger already holds (`HeadStore` keeps every accepted one). A cold log with no checkpoint history still needs one uncapped pass, unless ctspy confirms that the published hash tiles authenticate a tile top-down from a verified root (asked 2026-11-15). On 2026-11-18 the imported static-ct-api document is pinned to `09f3e51`, and that pin's citation blob is still `09f3e519fe79bcbdccadcf821182e3b488a14d71`. On On 2026-11-18, tlog-tiles at `09f3e51` says each entry in an entry bundle hashes to the corresponding hash in the level-0 tile (RFC 6962 section 2.1; that RFC is obsolete, succeeded by RFC 9162, which is Experimental and current), and that a client verifies the current checkpoint with that level-0 tile. It does not describe a top-down check from the checkpoint root through the higher hash tiles. |
| `cl.inclusion-erratum` | RFC 9162 section 2.1.3.2, erratum 8670 (held for document update) | [x] | `certledger/heads.py` | `tests/test_tree_heads.py::test_inclusion_even_case_terminates_with_fn_odd` (every size 1-130, every index, against `ctspy.merkle`; the printed and the corrected shift loop agree on every path, and the `fn == 0` exit is never taken); `test_inclusion_refuses_a_path_of_the_wrong_length_or_for_another_index` | phase 1 hardening, done 2026-11-13 |
| `cl.tlsa-match` | RFC 6698 sections 2.1 and 4.1 as updated by RFC 7671 sections 5, 9 (usages 0-3, selectors 0-1, matching 0-2; digest agility) | [x] | `certledger/dane.py` | `tests/test_dane.py::test_matching_types_and_selectors_over_a_presented_chain` (pure function, no DNS, no PKIX; expected digests from `cryptography`'s own DER and SPKI) | `cl.dane` part 1, done 2026-11-13 |
| `cl.der-finding` | asn1core `der_violations` (asn1core commit 2014676, 2026-11-13): report DER violations as data instead of raising | [x] | `certledger/entries.py` (`DerFinding`, `EntryRecord.der_findings`) | `tests/test_entries.py::test_the_strict_failure_is_recorded_by_rule_name` | done 2026-11-13 |
| `cl.reconcile-242m` | measurement | [x] | `ROADMAP.md` "Known costs", `PLAN.md`, `TRUST-MODEL.md` section 11, `certledger/walk.py` | the unsourced 242 million (first in e3b445b, with no log or head named) is deleted, and the figures are restated from signed heads in `tests/fixtures`: Xenon2026h2 3,024,195,456 at 2026-11-06T13:02:46Z (`production-sth.json`, verified offline under `log-pins.toml`) and Xenon2027h1 750,513,740 at 2026-11-06T19:45:53Z (`midwindow-corpus.json`, key held inline). Not resolved: `production-sth.json` says `fetched_utc` 2026-11-05T20:40:00Z while both its heads are timestamped 2026-11-06 | done 2026-11-14 (a81b4e6) |

Nineteen obligations, thirteen closed with a named test, six waiting on something named beside them. The
table used to read "18" while carrying nineteen rows, which is the sort of error a count kept in prose rather
than derived from the rows makes by itself.

Thirty-two obligations after the 2026-11-13 pass: eighteen closed (five added by that pass), fourteen open (eight
added). The second 2026-11-13 pass (below) closed four of the open rows and opened one: thirty-three, twenty-two
closed, eleven open. The six older open rows are unchanged; the eight new open rows are each blocked on something named in
its Milestone cell, and none has a test yet. `projecthub sync --check` will report the eight as unfiled until
the coordinator files their issues.

The `Where` column names modules by their path in this repository; it used to name a planned layout
(`verify/tree`, `store/cag`, `acquire/walk`, ...) that the code never adopted. A module marked
`(planned)` and a test marked `(to be written)` do not exist yet. `Milestone` is a phase of
`TRUST-MODEL.md` section 10, quoted from its Work and Exit test columns; `cl.self-transparency` at phase 4
(the "mirror diff runs clean" exit test) and the two release rows are judgements. RFC section numbers in
`Spec` were re-read from the RFC 9162 and RFC 6962 outlines through rfclib on 2026-11-07, which corrected
four cells: `cl.key-pins` cited section 3 (Submitters), and `cl.sth-verify`, `cl.monotonic`,
`cl.consistency` and `cl.inclusion` cited sections 2.1.1 and 2.1.2, which in RFC 9162 are the tree
definition and verifying a head from its entries.

Phase 1 landed in two modules: `certledger/keys.py` (the pin registry and the origin-keyed lookup)
and `certledger/heads.py` (monotonic head store, consistency on growth, inclusion bound to an
accepted head). Both depend on `ctspy` for the signature and Merkle layers rather than reimplementing
them, which is the reason that library exists.

Two things this does **not** claim. The shipped `keys/pins.toml` is empty: the real production keys in
`tests/fixtures/log-pins.toml` are test material, and trust model section 8 reserves a key decision
for a named human, so the deployment ring stays empty until one is recorded. And nothing in the package
fetches: these modules verify artifacts that are handed to them, so the acquisition loop that produces
those artifacts over an asserted path (`cl.multi-path`) is still open. What does fetch is
`tools/corpus.py`, a capture tool outside the package, and its output says so - `transport.verified` is
false because there is no anchor decision to verify TLS against, and the bytes are believed anyway, because
a published key signed a tree that contains them.

## Repair, 2026-11-13: the suite was red while two rows read done

`cl.dedupe` and `cl.cag-graph` were `[x]` while their named tests failed: 15 tests (`test_entries.py` 6,
`test_ca_graph.py` 5, `test_midwindow.py` 4) raised `asn1core.errors.DerViolation: PrintableString carries 1
character(s) outside X.680 Table 10: 26 [printable-charset]`. Reproduced on 2026-11-13 before any change. The
cause is a conflict between two correct things. asn1core closed `dk.printable-charset` on 2026-11-07, so
`certificate_parts(..., der=True)` - the default - refuses an `&` in a PrintableString; and the production
corpus holds a certificate that has one (Nimbus2027 index 120), which a log accepted, hashed and signed a tree
over. `entries.py` read every logged certificate with the strict default, so one certificate that a log
accepted took the whole store down. The row statuses were never wrong about the *behaviour*; they were wrong
about the *date*, since nothing re-ran them after the dependency moved. The standing lesson: a `[x]` is only as
current as the last time its test ran against the dependencies at HEAD.

Fix, in certledger only (asn1core was not touched): `entries.py` reads strict DER first and falls back to BER
(`der=False`), keeping the original slices either way, so identity stays SHA-256 of the TBS octets the log held.
`EntryRecord.der_strict` is False when only the lenient read worked, so the finding stays visible and is not
repaired away. A certificate that cannot even be framed becomes an `opaque` record keyed on the leaf octets
instead of raising. `_issuer_from_chain` goes through the same reader. After the change the suite is 135 passed,
`ruff check`, `ruff format --check` and `mypy --strict` clean, 96% coverage, and the same under `python -O`.
Both rows are `[x]` again on that evidence, and `cl.ber-read` records the repair.

The same pass replaced the `cA` detection. `_certificate_facts` used to test for the octets `01 01 ff` inside
the extension value, which says TRUE for a basicConstraints whose pathLenConstraint INTEGER merely ends in those
octets. `_basic_constraints_ca` now decodes the SEQUENCE and answers from structure (`cl.ca-flag`).

Proposal for asn1core (not implemented, that tree has another agent's work): expose the strict check as data,
for example `der_violations(buffer)` returning the tolerated deviations with their rule names and offsets.
certledger could then store the rule and offset (here `printable-charset` at 203) on the record instead of a bare
boolean; that is row `cl.der-finding`.

## Second pass, 2026-11-13: four rows closed, none of them waiting on the anchor decision

`cl.inclusion-erratum`, `cl.tlsa-match`, `cl.der-finding` and `cl.tls-observe` are closed with named tests; the
anchor and key-pin decision still gates `cl.fetch` and everything that needs a pinned log key, and none of this
touched it. Suite: 135 passed before, 176 after; `ruff`, `mypy` (the whole of `files`) and `-O` clean.

- **`cl.inclusion-erratum`.** Erratum 8670 is *held*, so the test tests behaviour and adopts none of its wording:
  for every tree size 1-130 and every index it checks that `HeadStore.verify_inclusion` accepts the path
  `ctspy.merkle` generates, that the printed step 4.b.ii ("until either LSB(fn) is set or fn is 0") and the
  erratum's reading ("until LSB(fn) is set") reach the same root, and that the `fn == 0` exit is never taken. The
  erratum's claim holds on the whole small-tree space; the shortened, extended and misplaced paths are refused.
- **`cl.tlsa-match`.** `certledger/dane.py`: record parsing, usability (RFC 6698 section 4.1 paragraph 7, the digest
  length of RFC 7671 section 9), digest agility, and the match of a presented chain. It is deliberately not
  authentication: DNSSEC state, path validation and the name check are other layers, and the module says so.
  `Outcome` keeps "no usable records" (TLS proceeds without DANE) apart from "usable records, no match" (abort),
  because folding them is how a downgrade hides (I7). `match_chain` reports every position for usages 0 and 2,
  position 0 included, and `trust_anchor_matches` applies the position-zero rule (`cl.dane-position-zero`, below).
- **`cl.der-finding`.** `EntryRecord.der_findings` holds asn1core's findings (`rule`, `message`, `offset`) for every
  certificate a strict reader refused. The corpus's one such certificate (Nimbus2027 index 120) reports
  `printable-charset`. `cl.ber-read`'s `der_strict` boolean stays, and now has a reason beside it. Not done:
  switching the lenient read to asn1core's new `lenient_values` middle road, which would distinguish "bent a value
  rule" from "bent a spelling rule" structurally; a row below.
- **`cl.tls-observe`.** `certledger/endpoint.py` is design and offline code, and is the contract trustatlas's
  `ta.host_chain_in` was waiting for: artifact `certledger.host-chain/1`, one row per host, statuses `captured`,
  `refused`, `timeout`, `no_tls`, `skipped` and a sixth that certledger proposes, `limit`. Every row says
  `peer_asserted: true` and `tls_verified: false`: the handshake runs with verification off and no trust store,
  because the artifact is a record of what was presented and not a verdict. A captured row retains each
  certificate as raw DER with its SHA-256 and, where asn1core can frame it, its SPKI SHA-256; `validate` refuses a
  captured row without them. `ObservationRun` is the one-handshake-per-host-per-run rule as an object. **No third-party
  host was contacted**: every test dials a listener on 127.0.0.1, and a live run is the owner's (`cl.tls-observe-live`).

New open rows from this pass:

| Id | Spec | Status | Where | Evidence | Milestone |
|---|---|---|---|---|---|
| `cl.der-finding-lenient-values` | asn1core `lenient_values` (value rules bent, spelling rules kept) | [x] | `certledger/entries.py` (`_parse_lenient`: strict DER, then DER with `lenient_values=True`, then BER) | `tests/test_entries.py::test_the_ampersand_certificate_is_read_with_der_spelling_and_a_ber_spelled_one_falls_through` (a spy on `parse_certificate` shows the ampersand certificate never reaches the BER read; a corpus certificate with its outer length spelled in one more octet fails both DER reads and is read by BER). `_split_certificate` still tries DER then BER only; it slices and does not read values, so it needed no change | follow-up |
| `cl.dane-position-zero` | RFC 6698 section 2.1.1 (usage 0 "a CA certificate", usage 2 "a certificate"), RFC 7671 section 5.2 paragraph 1 ("2 0 0" records publishing the server certificate in full); read through rfclib 2026-11-13, errata 3594 (rejected) does not touch it | [x] | `certledger/dane.py` (`trust_anchor_matches`), `certledger/entries.py` (`certificate_ca_flag`) | decided by the RFC text, not by `pkix` (whose path walk this does not call): usage 2 may anchor at position 0, usage 0 only when that certificate asserts cA; usages 1 and 3 anchor nothing. `tests/test_dane.py::test_usage_2_may_anchor_at_position_zero_because_rfc_7671_lets_a_record_publish_the_server_certificate`, `::test_usage_0_may_not_anchor_at_a_position_zero_that_is_not_a_ca` (no basicConstraints, and cA=FALSE), `::test_usage_0_may_anchor_at_position_zero_when_that_certificate_asserts_ca`, `::test_matches_deeper_in_the_chain_anchor_and_end_entity_usages_anchor_nothing`. Neither RFC states the rule in one sentence: the decision is a reading, recorded in the `dane.py` docstring, and the owner may overrule it | done 2026-11-13 |
| `cl.dane-topmost-signed-by` | RFC 7671 section 5.2.3 paragraph 10 (counting the list items of the section's second paragraph): with a "2 1 0" record and no chain element matching, RECOMMENDED to accept a chain whose topmost certificate is signed by that key and unexpired, provided the rest of the chain passes validation, including the leaf name checks. RFC 7671 has no erratum; RFC 6698's 3594 is rejected and not on this rule | [x] | `certledger/dane.py` (`topmost_signed_by`, `TopmostStatus`; signature by `pkix.validity.check_signature_with_spki` over the stored tbs octets, validity by `pkix.validity.check_validity` at the caller's `at`; `pkix` is a sibling dependency, justified in `docs/strategy.md`) | `tests/test_dane_topmost.py::test_a_chain_topped_by_a_certificate_the_record_key_signed_is_eligible`, `::test_a_chain_topped_by_a_certificate_another_key_signed_is_not_eligible`, `::test_an_expired_or_not_yet_valid_topmost_certificate_is_not_eligible`, `::test_it_does_not_apply_when_a_chain_element_already_matches_a_dane_ta_record`, `::test_a_signature_over_altered_stored_bytes_is_not_eligible`, `::test_a_signature_the_policy_refuses_to_verify_is_unsupported_not_forged`. Answers the two checks and the precondition only; the rest of the chain and the leaf name check stay the path builder's, and the trust-anchor question stays the owner's | done 2026-11-13 |
| `cl.tls-observe-driver` | `pkgtrust.hosts/1` in, `certledger.host-chain/1` out (`docs/host-chain-1.md`); PORTFOLIO.md section 9 item 15: one TLS handshake per host per run | [x] | `tools/tls_observe.py` | `tests/test_tls_observe_driver.py::test_the_driver_refuses_to_run_without_a_named_vantage_and_host_list` (also pins one handshake for a duplicate host, a written artifact that passes `endpoint.validate` and is byte-stable, and a malformed host list refused without a traceback; all against 127.0.0.1 listeners, the capture tests skipped where `get_unverified_chain` is absent). The driver has no default vantage or host list and dials nothing without both. IP literals in the host list are dialled; names pkgtrust rejected become `skipped` rows. A live run is still the owner's: `cl.tls-observe-live` | done 2026-11-14 (ea952cb) |
| `cl.tls-observe-py312` | round-16 review D1 finding 9; `ssl.SSLSocket.get_unverified_chain` is Python 3.13 (the `endpoint.py` docstring) and `requires-python` is ">3.12", which admits 3.12.10, where the method is absent and `observe` raised `AttributeError` on every successful handshake | [x] | `certledger/endpoint.py` (`_require_chain_capture`, called by `observe` and `ObservationRun.__post_init__`): the library's own `ObservationError` before the name is resolved. The `requires-python` floor is left as it is, because every other module works on 3.12; the only other reader, `getpeercert(binary_form=True)`, returns the leaf alone and a leaf-only row would present a truncated chain as the peer's (policy: owner may instead raise the floor to ">=3.13") | `tests/test_tls_observe.py::test_an_interpreter_without_get_unverified_chain_is_refused_loudly_before_any_dial` (fails on the committed code: no error, the dial goes ahead; not run on a real 3.12 interpreter, the method is removed with `monkeypatch.delattr`) | done 2026-11-14 |

## The pkgtrust host-measurement contract

pkgtrust writes `pkgtrust.hosts/1`; certledger owns CT history by name and answers with
`certledger.host-evidence/2` (`/1` until 2026-11-14), one row per host, joined on `host`. ctspy owns SCT parsing, namespy CAA and TLSA,
trustatlas the store join; none of that is here. What is built (`cl.names`, `cl.host-evidence`): SAN name
extraction, a name index over *stored* entries deduplicated on certificate identity, wildcard handling per RFC
9525 section 6.3, and the artifact, whose mandatory `coverage` block makes every answer say which logs were
walked and which ranges were not. With the store as it is, every real host answers `not-walked`, and
`may_claim_absent` is False in every row the module can write (invariant I5; `cl.multi-path` is open). A name
lookup is not an operation RFC 6962 or 9162 logs offer, so real answers need a full or issuer-partitioned walk,
which needs `cl.fetch`, which waits on the anchor and key-pin decision. `crt.sh` is not a substitute under the
self-sufficiency rule. What waits on that decision: `cl.fetch`, `cl.host-evidence-live`, `cl.static-tiles`.
What waits on another owner: `cl.tls-observe` (where chain capture lives), `cl.tlsa-match` and `cl.dane`
(namespy), `cl.static-tiles` (ctspy tile reader).

## What trustatlas reads, 2026-11-14

trustatlas reads two certledger artifacts and never certledger's store: `certledger.host-chain/1`, for
`ta.host_chain_in` and `ta.host_reach`, and a coverage index, for `ta.consume_index`. The leases for these rows
were refused with `NOT_READY: project not Active (12)`, because certledger is not Active on the board. The rows
below are the owner-assigned unblocking pass, recorded here because the board did not hand them out.

| Id | Spec | Status | Where | Evidence | Milestone |
|---|---|---|---|---|---|
| `cl.host-chain-schema` | the `certledger.host-chain/1` contract, ratified in PORTFOLIO.md section 9 item 15 with the sixth status `limit`; peer order cited from RFC 9846 section 4.5.1 paragraph 7 and RFC 7671 section 5.2.2 paragraph 2, read through rfclib 2026-11-14 | [x] | `docs/host-chain-1.md` (the schema in prose, with an example document), `certledger/endpoint.py` (`validate`) | `tests/test_tls_observe.py::test_the_six_statuses_are_pinned_in_order`, `::test_validate_accepts_well_formed_rows_of_every_status`, `::test_validate_refuses_each_hostile_or_malformed_shape_without_raising` (44 cases, among them a captured row without raw bytes, a forged `spki_sha256`, a missing receipt field, an unknown key such as `trusted`, a duplicate host, `true` as a port or position, and oversize base64, none of which raises), `::test_the_example_in_the_schema_document_validates_and_lists_every_status`, `::test_observe_refuses_a_port_no_row_could_carry`. `validate` now recomputes the SPKI digest from the retained bytes, because that digest is trustatlas's join key | done 2026-11-14 |
| `cl.dane-gate` | RFC 4035 section 4.3 paragraphs 2-5; RFC 6698 section 4.1 paragraphs 2-5 and 9; RFC 7671 section 4 paragraph 1, section 5.1 paragraphs 2 and 4, section 5.2 paragraph 5; RFC 8749 section 4.1.2.1 paragraph 3 (no DLV). Errata: RFC 6698 3594 rejected; RFC 4035's verified errata are not on section 4.3; RFC 7671, 7218 and 8749 have none; read through primarysource 2026-11-14 | [x] | `certledger/danegate.py` (`dane_gate`, `DaneVerdict.apply`, `DnssecStatus`, `GateStatus`) | the DNSSEC status is data, spelled as `namespy.validate.SecurityStatus`; bogus, insecure and indeterminate read no record; only a secure DANE-EE(3) match authenticates; usages 0-2 wait as `PATH_VALIDATION_PENDING`; `apply` only clears `PathOutcome.authenticated` and `states.assess` decides (UNAUTHENTICATED, invariant 7). Stricter than RFC 6698, which lets a client with no usable records proceed with plain TLS. `tests/test_dane.py::test_impostor_endpoint_is_unauthenticated`, `::test_secure_and_matching_dane_ee_authenticates_and_assess_decides_the_state`, `::test_a_bogus_rrset_is_unauthenticated_and_its_records_are_never_read`, `::test_an_insecure_or_indeterminate_rrset_authenticates_nothing_even_when_it_would_match`, `::test_a_secure_rrset_of_unusable_records_is_not_the_same_answer_as_a_mismatch`, `::test_a_usage_0_1_or_2_match_waits_for_path_validation_and_does_not_authenticate` | `cl.dane` part 2, done 2026-11-14 (82d4af5) |
| `cl.key-pins-v2-logid` | RFC 9162 section 4.4 paragraphs 1-4 and section 4.10 paragraphs 3-4 (a v2 `LogID` is the DER content of the log's OID, `opaque LogID<2..127>`); RFC 6962 section 3.2 paragraph 7 (the v1 `key_id` is the SHA-256 of the DER SPKI); read through primarysource 2026-11-14 | [x] | `certledger/keys.py` (`LogPin.log_oid`, `verify_sth`) | `tests/test_key_pins.py::test_a_v2_sth_is_matched_on_its_pinned_log_oid_never_on_the_key_hash`, `::test_a_pin_without_a_log_oid_refuses_every_v2_sth`, `::test_a_malformed_or_oversize_log_oid_is_refused_at_load`, `::test_two_pins_sharing_a_log_oid_are_refused`. Before this, `verify_sth` compared a v2 STH's `log_id` with the 32-byte key hash, so no conforming v2 log could verify (it failed closed). A pin now takes an optional dotted-decimal `log_oid`, encoded by asn1core; a pin without one refuses every v2 STH. No real pin was added: `keys/pins.toml` stays empty until the owner's key-pin decision | phase 1 hardening, done 2026-11-14 (96131a1) |
| `cl.coverage-index` | PORTFOLIO.md section 5 (`certledger` store → index → map), trustatlas's `ta.consume_index`; RFC 9162 section 8.2 paragraphs 2 and 4 (steps 3, 5), section 5.6 paragraphs 3, 7-9 and 11, section 5 paragraphs 12-13; trust model I5 and section 9; read through primarysource 2026-11-14 | [x] | `coverage.document`, `coverage.validate` and `coverage.render` in `certledger/coverage.py`; `docs/coverage-index-1.md` | `tests/test_coverage_index.py::test_an_unwalked_range_is_reported_as_unwalked_never_absent`, `::test_a_fully_walked_log_is_complete_because_its_root_matches`, `::test_a_partial_walk_shows_exact_gaps_with_their_reasons`, `::test_completeness_is_the_root_hash_never_a_count`, 37 hostile `validate` cases, `::test_the_example_in_the_schema_document_validates`. **Contract only**, built on the owner's 2026-11-14 instruction to build to the standard: over today's empty store every log is `unwalked`, and `may_claim_absent` is False in every row until `cl.multi-path` (it requires two independent path classes, stricter than `WalkReport.may_claim_absent`, which lets the root hash alone support absence). Awaiting ratification: the schema name, its states and reason classes, publishing before `cl.fetch`, and which absence rule the contract takes | standards pass, done 2026-11-14 (55339b2) |

## Standards pass, 2026-11-14

Three research passes read RFC 9162, RFC 6962, RFC 5280 and its updates, RFC 9525, RFC 6698, 7671, 7673, 4035, RFC 9846,
RFC 6066 and RFC 6960 through primarysource and listed where certledger fell short of the text, measured against the
standard rather than against what this roadmap defers. Two findings contradicted a MUST or an invariant and are fixed:
precert facts read from unsigned `extra_data` (I2; `cl.precert-signed-facts`), and a DANE-TA Cert(0) Full(0) server
answered as an impostor (RFC 7671 section 5.2.2 paragraph 5; `cl.dane-ta-full-absent`). Everything here is offline, with
injected inputs; nothing was fetched. Still open from that research, each waiting on a named decision: proving an older
STH consistent instead of stopping (RFC 6962 section 5.4 paragraph 2 against invariant I4), the TLS-extension and OCSP
SCT channels (a second handshake per host against PORTFOLIO.md section 9 item 15, or a TLS 1.3 key schedule built on
`cryptography`), RSA and Ed25519 log keys (ctspy), and a v2 walk (no deployed v2 log).

| Id | Spec | Status | Where | Evidence | Milestone |
|---|---|---|---|---|---|
| `cl.precert-signed-facts` | Trust model I2; RFC 6962 section 3.2 paragraphs 5 and 9; RFC 9162 section 3.2 paragraph 3 | [x] | `certledger/entries.py` (`EntryRecord.signed_certificate`), `names.py`, `hostevidence.py` | `tests/test_precert_binding.py::test_a_stored_precertificate_whose_tbs_differs_from_the_leaf_is_not_indexed`. Names, SPKI, cA and validity of a precert entry come from the leaf's signed `tbs_certificate`, never from the unsigned `extra_data` copy (this contradicted I2 before) | standards pass, done 2026-11-14 (a5359ae) |
| `cl.precert-binding` | RFC 6962 section 3.2 paragraph 9 and section 3.1 paragraph 2 (Precertificate Signing Certificate, EKU 1.3.6.1.4.1.11129.2.4.4); RFC 9162 section 3.2 paragraph 3 | [x] | `certledger/precert.py`, `EntryRecord.precert_binding` | `tests/test_precert_binding.py::test_the_psc_rewrite_is_tolerated_and_nothing_else_is`, `::test_every_production_precert_is_bound_including_the_thirteen_psc_rewrites` (all 121 corpus precerts bind, 13 through the PSC rewrite) | standards pass, done 2026-11-14 (a5359ae) |
| `cl.names-ulabel` | RFC 9525 section 6.3 paragraph 3 (U-labels MUST be converted to A-labels) | [x] | `certledger/names.py` (`reference_name`, through `pkix.identity.reference_identifier`), `hostevidence.py` | `tests/test_names.py::test_a_u_label_host_is_queried_as_its_a_label` | standards pass, done 2026-11-14 (a5359ae) |
| `cl.host-evidence-issuer-label` | RFC 6962 section 3.2 paragraph 8 (`issuer_key_hash` is signed only for precerts); section 4.6 (`extra_data` unsigned) | [x] | `certledger/hostevidence.py`: schema bumped to `certledger.host-evidence/2` | `tests/test_host_evidence.py::test_issuer_rows_say_whether_the_log_signed_the_issuer`. Each issuer row carries one of `issuer_key_hash` (signed), `chain_asserted_issuer_spki_sha256` (unsigned) or `issuer_unknown`, plus `authenticated` | standards pass, done 2026-11-14 (a5359ae) |
| `cl.attribution` | RFC 6962 section 3.1 paragraphs 2, 15 and 17, section 3.2 paragraph 8; RFC 9162 section 4.7 paragraph 4, section 5.6 paragraph 6, section 11.3 paragraph 1 | [x] | `certledger/attribution.py` | `tests/test_attribution.py::test_an_x509_entry_whose_chain_head_did_not_sign_it_is_not_attributed` and 14 more. Corpus: 225 of 238 attributed by signature under sigwire's DEFAULT policy (13 SHA-1-signed PSCs are UNKNOWN), 238 under LEGACY, 0 refuted. Links beyond chain[0] and the PSC link are not yet checked | standards pass, done 2026-11-14 (41df835) |
| `cl.name-constraints` | RFC 5280 section 4.2.1.10 paragraphs 1, 3 and 4 (RFC 9549 section 2.2) | [x] | `certledger/constraints.py` | `tests/test_name_constraints.py::test_a_leaf_outside_its_issuer_permitted_subtree_is_a_finding`, `::test_an_unprocessable_constraint_form_is_unknown_never_satisfied`. One answer per issuing certificate, not per SPKI; every corpus certificate is unconstrained | standards pass, done 2026-11-14 (1a2f1a9) |
| `cl.profile-findings` | RFC 5280 section 4.2.1.6 paragraphs 3, 6 and 12; 4.2.1.9 paragraphs 2, 4 and 5; 4.2.1.10 paragraphs 1, 3 and 5; 4.2.1.1 paragraphs 2, 3 and 5 (RFC 9925 section 3.3 paragraph 3) | [x] | `certledger/profile.py` | `tests/test_profile_findings.py::test_an_underscore_dnsname_is_a_finding_not_an_indexed_name` and 23 more. Corpus: 173 of 238 certificates carry `dnsname-preferred-syntax` (underscored CT-monitoring names); `names.py` still indexes them | standards pass, done 2026-11-14 (b137fd6) |
| `cl.dane-ta-full-absent` | RFC 7671 section 5.2.2 paragraph 5 (MUST verify a chain whose DANE-TA Cert(0) Full(0) anchor is absent from the handshake) | [x] | `certledger/danepath.py`, `danegate.py` | `tests/test_dane_path.py::test_a_dane_ta_full_certificate_absent_from_the_handshake_still_authenticates` (the gate answered NO_MATCH, the impostor answer, before) | standards pass, done 2026-11-14 (a7fa68d) |
| `cl.dane-ta-path` | RFC 7671 section 5.2 paragraph 5, 5.2.1 paragraph 2, 5.2.3 paragraph 10, 10.2 paragraph 3, 4 paragraph 1 | [x] | `certledger/danepath.py`, `danegate.py` | `tests/test_dane_path.py::test_a_presented_anchor_matched_by_digest_authenticates_after_the_walk_and_the_name_check`, `::test_the_ta_certificates_path_length_constraint_is_applied`, `::test_the_topmost_signed_by_fallback_authenticates_only_with_the_rest_of_the_chain`, `::test_pkix_usages_need_a_trust_store_and_never_fall_back`. Revocation is not checked and each attempt records `revocation_checked=False` | standards pass, done 2026-11-14 (a7fa68d) |
| `cl.dane-reference-ids` | RFC 7671 section 10.2 paragraphs 2-3, section 7 paragraph 4; RFC 7673 section 3.3 paragraph 1, 4.1 paragraphs 2-3, 4.2 paragraph 2 | [x] | `certledger/danenames.py` | `tests/test_dane_names.py::test_an_insecure_srv_never_adds_the_target_as_a_reference_identifier` | standards pass, done 2026-11-14 (a7fa68d) |
| `cl.dnssec-bind` | RFC 4035 section 4.3 paragraphs 2-5; RFC 7673 section 3.1 paragraph 3, 3.4 paragraph 3 | [x] | `certledger/dnssecbind.py`, `danegate.py` | `tests/test_dnssec_bind.py::test_a_secure_verdict_for_another_owner_name_does_not_open_the_gate` | standards pass, done 2026-11-14 (a7fa68d) |
| `cl.log-params` | RFC 9162 section 4.1 paragraphs 1-2 | [x] | `certledger/logparams.py` | `tests/test_log_params.py::test_a_pin_without_mmd_cannot_audit_mmd`. No real parameters are recorded: they arrive with the owner's key-pin decision | standards pass, done 2026-11-14 (ea3e974) |
| `cl.sth-timestamps` | RFC 9162 section 4.10 paragraphs 1 and 5; RFC 6962 section 3.4 paragraph 8 | [x] | `certledger/sthaudit.py` | `tests/test_sth_audit.py::test_a_head_older_than_its_newest_leaf_is_a_finding`. Monotonicity is checked in tree-size order, because front ends may lag (RFC 9162 section 5 paragraph 4) | standards pass, done 2026-11-14 (ea3e974) |
| `cl.sth-frequency` | RFC 9162 section 4.10 paragraph 1, 4.1 paragraph 2, 8.3 paragraph 3, 11.3 paragraph 3 | [x] | `certledger/frequency.py` | `tests/test_sth_frequency.py::test_more_sths_than_the_count_in_one_mmd_is_proof` | standards pass, done 2026-11-14 (ea3e974) |
| `cl.final-sth` | RFC 9162 section 4.1 paragraph 2, 4.13 paragraph 2, 9 paragraph 4 | [x] | `certledger/frozen.py` | `tests/test_frozen_log.py::test_a_head_beyond_the_final_sth_is_misbehaviour` | standards pass, done 2026-11-14 (ea3e974) |
| `cl.entry-availability` | RFC 9162 section 8.2 paragraph 6 (step 3), section 5 paragraphs 12-13 | [x] | `certledger/availability.py` | `tests/test_availability.py::test_a_gap_older_than_mmd_becomes_a_finding` | standards pass, done 2026-11-14 (ea3e974) |
| `cl.sct-channels` | RFC 6962 section 3.3 paragraph 10, 3.3.1 paragraph 3; RFC 6066 section 8 paragraph 16; RFC 9846 section 4.5.1 paragraph 6, 4.2.2; RFC 9162 section 8.1.1 paragraph 1, 8.1.6 paragraph 2 | [x] | `certledger/sctchannels.py`, `endpoint.SCT_CHANNEL_LIMIT` (in `LIMITS`), `docs/host-chain-1.md` | `tests/test_sct_channels.py::test_the_client_hello_requests_no_sct_channel_and_the_artifact_says_so` (reads the ClientHello `ssl` actually sends: no extension 5, 18 or 52, so only the X.509 channel is observed and compliance may not be evaluated) | standards pass, done 2026-11-14 (b42165a) |
| `cl.sct-verify` | RFC 9162 section 8.1.3 paragraphs 1 and 3; RFC 6962 section 3.3 paragraph 4 | [x] | `certledger/sctverify.py` | `tests/test_sct_verify.py::test_an_embedded_sct_verifies_against_a_pinned_log_and_an_unpinned_one_is_undecided` | standards pass, done 2026-11-14 (35dbb2f) |
| `cl.sct-issuer-by-signature` | RFC 6962 section 3.2 paragraph 8; RFC 9162 section 4.7 paragraph 4; RFC 9846 section 4.5.1 paragraphs 7-8 | [x] | `certledger/sctverify.py` (`choose_issuer`) | `tests/test_sct_verify.py::test_a_misordered_chain_is_undecided_not_refuted` | standards pass, done 2026-11-14 (35dbb2f) |
| `cl.ocsp-sct` | RFC 6962 section 3.3 paragraph 1, 3.2 paragraphs 10 and 15; RFC 6960 section 4.2.1 paragraph 15, 4.1.1 paragraphs 19-22; RFC 9162 section 7.1.1 paragraph 1 | [x] | `certledger/ocspsct.py` | `tests/test_ocsp_sct.py::test_scts_in_a_stapled_response_for_another_cert_id_are_refused` | standards pass, done 2026-11-14 (35dbb2f) |
| `cl.precert-link` | RFC 6962 section 3.2 paragraphs 8-9; RFC 9162 section 7.1.2 paragraph 1, 3.2 paragraph 3 | [x] | `certledger/precertlink.py` | `tests/test_precert_link.py::test_a_final_certificate_links_to_its_precert_by_reconstructed_tbs`. A link is a relation; identities stay separate | standards pass, done 2026-11-14 (821f93d) |
| `cl.sct-inclusion` | RFC 9162 section 8.1.5 paragraphs 1-2, 6.4 paragraph 2, 8.3 paragraph 7; RFC 6962 section 3.4 | [x] | `certledger/sctinclusion.py` | `tests/test_sct_inclusion.py::test_an_embedded_sct_leaf_is_proved_into_an_accepted_head`. A failed path is NOT_INCLUDED, HEAD_TOO_OLD or UNKNOWN by the head's age, never absent | standards pass, done 2026-11-14 (821f93d) |
| `cl.v2-transitem` | RFC 9162 section 4.5 paragraph 2, 6.3 paragraph 2, 6.4 paragraph 1, 4.11 paragraph 2, 4.12 paragraph 2 | [x] | `certledger/transitem.py` (ctspy declines v2 SCTs and TransItemList for now; candidate for extraction) | `tests/test_transitem.py::test_a_transitem_list_without_an_sct_item_is_refused`, `::test_an_unknown_transitem_type_is_kept_opaque`, `::test_an_inclusion_proof_transitem_verifies_against_a_supplied_root` | standards pass, done 2026-11-14 (14c57ae) |
| `cl.v2-sct` | RFC 9162 section 4.8 paragraph 6, 4.7 paragraph 2, 8.1.2 paragraph 3, 8.1.3 paragraphs 2-3, Appendix A paragraph 4 | [x] | `certledger/transitem.py` | `tests/test_transitem.py::test_a_v2_sct_beside_v1_verifies_over_a_tbs_without_both_extensions` | standards pass, done 2026-11-14 (14c57ae) |
| `cl.v2-transparency-info` | RFC 9162 section 7.1 paragraph 1, 7.1.1 paragraph 1, 7.1.2 paragraph 1; RFC 6960 section 4.2.1 paragraph 15 | [x] | `certledger/transitem.py`; `certledger/entries.py` counts 1.3.101.75 as SCT-bearing | `tests/test_transitem.py::test_a_single_wrapped_transparency_extension_is_refused`, `::test_the_ocsp_single_extension_form_is_read`, `tests/test_entries.py::test_a_v2_transparency_information_extension_counts_as_sct_bearing` | standards pass, done 2026-11-14 (14c57ae) |
| `cl.sct-rsa` | RFC 6962 section 2.1.4 paragraph 1 (logs sign with ECDSA P-256 or RSA), section 3.2 paragraph 7 | [x] | `certledger/sctverify.py`, `certledger/keys.py` (`LogPin.key_type`, `public_key`) | `tests/test_sct_verify.py::test_an_rsa_log_sct_verifies_against_a_pin_loaded_from_toml`, `tests/test_key_pins.py::test_an_rsa_pin_loads_and_a_short_rsa_key_is_refused` (an RSA key under 2048 bits is refused on load, the minimum RFC 6962 states) | standards pass, done 2026-11-14 (35dbb2f, c926146) |
| `cl.key-rsa-sth` | RFC 6962 section 3.5 paragraph 2, section 2.1.4 paragraph 1; RFC 9162 section 10.2.2 paragraph 7 (Table 11 registers no RSA scheme) | [x] | `certledger/keys.py` (`verify_sth`, `_verify_rsa_v1`) | `tests/test_key_pins.py::test_an_rsa_pin_verifies_a_v1_sth_and_refuses_everything_else`. Verified with `ctspy.loglist.verify_pkcs1_sha256` over ctspy's own `SignedTreeHeadV1.transcript()`; the dispatch belongs in `ctspy.sth.verify` and moves there if ctspy takes it | standards pass, done 2026-11-14 (c926146) |
| `cl.key-ed25519` | RFC 9162 section 2.2 paragraph 1, section 10.2.2 paragraph 7, section 4.10 paragraph 7 | [x] | `certledger/keys.py` (`_verify_ed25519_v2`) | `tests/test_key_pins.py::test_an_ed25519_pin_verifies_a_v2_sth_and_refuses_a_v1_one` (v1 logs may use only P-256 or RSA). A v1 SCT under an Ed25519 pin is undecided, untested | standards pass, done 2026-11-14 (c926146) |
| `cl.attribution-chain-links` | RFC 6962 section 3.1 paragraphs 15 and 17; RFC 9162 section 5.6 paragraph 6, section 11.3 paragraph 1 (RFC 6962 erratum 4204 is Reported, not relied on) | [x] | `certledger/attribution.py` (`Attribution.chain_links`) | `tests/test_attribution.py::test_a_broken_link_deeper_in_the_chain_is_a_finding_with_its_index`, `::test_an_unverifiable_link_is_unknown_never_broken`. Corpus: 246 links, all verified under LEGACY, 243 UNKNOWN under DEFAULT (SHA-1 RSA issuers), 0 broken. Now through `pkix.validity.check_signature_with_spki` (pkix ea70feb) | standards pass, done 2026-11-14 (e939e44) |
| `cl.attribution-psc-x509` | RFC 6962 section 3.1 paragraph 2 (a Precertificate Signing Certificate issues only precertificates) | [x] | `certledger/attribution.py` (`Finding.PSC_HEADS_X509_ENTRY`) | `tests/test_attribution.py::test_a_psc_heading_an_x509_entry_is_a_finding` | standards pass, done 2026-11-14 (e939e44) |
| `cl.mmd-audit` | RFC 9162 section 8.3 paragraphs 3, 5 and 7, section 11.3 paragraph 2, section 8.1.5 paragraph 2; RFC 6962 section 5.4 paragraph 3 | [x] | `certledger/mmdaudit.py` (`audit_mmd`) | `tests/test_mmd_audit.py::test_an_sct_unincorporated_after_mmd_is_a_violation_with_proof`, `::test_a_forged_sct_never_gives_a_violation`, `::test_a_head_inside_the_mmd_window_is_pending`. A VIOLATION needs a genuine SCT, a due head covering the index and a failed proof, and keeps all three; it is not an absence claim (I5) | standards pass, done 2026-11-14 (bd752e0) |
| `cl.audit-feed` | RFC 9162 section 8.3 paragraph 5, section 11.3 paragraphs 2-3; trust model section 8 | [x] | `certledger/auditfeed.py` (`feed`, `assess_with_audits`) | `tests/test_audit_feed.py::test_a_signed_misbehaviour_finding_freezes_publication_through_assess`, `::test_an_availability_finding_alone_leaves_the_state_unchanged`. Signed misbehaviour reaches `states.assess` as an incident outcome (DIVERGENT plus freeze); availability and freshness are alerts beside the state. `states.py` unchanged | standards pass, done 2026-11-14 (bd752e0) |
| `cl.v2-leaf` | RFC 9162 section 4.7 paragraphs 1-2, section 4.5 paragraph 2, section 5.6 paragraph 3, section 2.1.1 paragraph 5 | [x] | `certledger/transitem.py` (`parse_leaf_v2`, `LeafV2`) | `tests/test_transitem.py::test_a_v2_leaf_is_hashed_over_its_exact_transitem_and_classified` | standards pass, done 2026-11-14 (844d544) |
| `cl.v2-walk` | RFC 9162 section 5 paragraphs 6-7 and 12-14, section 5.6 paragraphs 1-3 and 7-11, section 4.4, section 4.10 paragraph 7 | [x] | `certledger/v2walk.py` (`LogWalkV2`, `V2WalkReport`; reuses `walk.py`'s fetcher, budget and gap types) | `tests/test_v2_walk.py::test_v2_entries_hash_to_the_v2_sth`, `::test_an_empty_page_within_the_tree_is_unfetched_never_absent`, `::test_a_v1_leaf_in_a_v2_response_is_a_finding_and_still_hashed`, `::test_an_altered_leaf_leaves_the_walk_incomplete_however_the_counts_agree`, `::test_errors_are_classified_per_section_5_and_never_retried_inside_the_pass`. Synthetic v2 log only; the entries' `sct` and `submitted_entry` are not yet verified | standards pass, done 2026-11-14 (844d544) |

## Leaf collection for weak-key screening, 2026-11-15

The owner's purpose and the plan are in `HARVEST-PLAN.md` ("Leaf collection for weak-key screening"). Findings belong to
`keyproof`, never to certledger.

**Bulk capture started 2026-11-16** after the M: volume failed and artifacts moved to `CERTLEDGER_DATA`
(`D:\data\certledger`, repository `.env`, `certledger/datapath.py`). The named logs are DigiCert Sphinx2026h1 and
Wyvern2026h1; Sectigo Elephant, Mammoth, Sabre and Tiger 2026h1 plus Mammoth and Sabre 2026h2; and the tiled logs
IPng Gouda2026h1, Halloumi2026h1 and Google CoachAndHorses2026h2. Each run is budget-capped
(`tools/preserve_beginnings.py`, `tools/preserve_tiles.py`); an unread range stays unfetched. Heads are journaled by
`tree_size` (`tools/heads_journal.py`). No tree is claimed complete.

| Id | Spec | Status | Where | Evidence | Milestone |
|---|---|---|---|---|---|
| `cl.artifact-root` | owner decision 2026-11-16 (M: volume failure; HARVEST-PLAN storage is a local data directory, never the repository) | [x] | `datapath.data_root` in `certledger/datapath.py` (`data_root`, `trustatlas_root`); repository `.env` (`CERTLEDGER_DATA`, `TRUSTATLAS_DATA`) | `tests/test_datapath.py::test_an_unset_root_is_refused` (also pins the env file and that the process environment overrides it). A path is configuration, not a trust input | done 2026-11-16 |
| `cl.harvest-io` | preserve shard format from `tools/preserve_beginnings.py` (CLE1, index plus leaf and extra) | [x] | `harvestio.iter_cle1_file` in `certledger/harvestio.py` (`iter_cle1_file`, `iter_entry_records`) | `tests/test_harvestio.py::test_cle1_file_yields_each_record` (also pins shard order, torn framing, and a preserve receipt that stays unauthenticated) | done 2026-11-16 |
| `cl.heads-journal` | HARVEST-PLAN sequencing step 1 (heads keyed on `tree_size`, both `logs` and `tiled_logs`); BROWSER-POLICY.md §5 | [x] | `heads_journal.place` in `tools/heads_journal.py` | `tests/test_heads_journal.py::test_same_tree_size_is_not_rewritten_when_the_timestamp_moves` (a larger size is a new file; a second root is stored beside the first; a tiled checkpoint with grease still verifies) | done 2026-11-16 |
| `cl.issuer-harvest-order` | owner decision 2026-11-15 (HARVEST-PLAN.md "Leaf collection for weak-key screening"); RFC 6962 section 3.1 and RFC 9162 section 5.6 (the chain in `extra_data`); no search-by-issuer message exists (RFC 9162 section 5) | [x] | `harvest.issuer_order` in `certledger/harvest.py` | `tests/test_harvest.py::test_every_issuer_is_ordered_before_its_leaves`. Sub-CAs are derived from stored chains first; leaves are partitioned by the issuer SPKI that `attribution.py` proved (`signed`) and otherwise by the chain-asserted one, labelled so; no request is made by issuer | done 2026-11-16 |
| `cl.ca-catalog` | owner decision 2026-11-15; trustatlas `ta.ca_catalog`; trust model I2 (an unsigned chain proves nothing) | [x] | `catalog.document`, `catalog.validate` in `certledger/catalog.py`; `docs/ca-catalog-1.md`; artifact `certledger.ca-catalog/1` | `tests/test_ca_catalog.py::test_a_sub_ca_seen_only_in_extra_data_is_catalogued_as_chain_asserted`. Each CA carries its certificate and SPKI SHA-256, cA and PSC flags, the logs and indices that showed it, and each issuer edge marked signed or chain-asserted; `validate` is hardened like `endpoint.validate` | done 2026-11-16; Sphinx sample of 2000 entries catalogued under `CERTLEDGER_DATA` (default policy: most edges chain-asserted because SHA-1 is unknown, not broken) |
| `cl.leaf-census` | owner decision 2026-11-15 (the census half of `cl.leaf-corpus`); `asn1core.keys.key_material` with `lenient=True` | [x] | `leafcensus.run_census` in `certledger/leafcensus.py`; `tools/leaf_census.py` | `tests/test_leaf_census.py::test_a_mixed_shard_counts_every_class_and_its_pem_meta_validates`. Counts by `curve_name`, RSA bit length and family; PEM fallback for P-521, RSA and compressed points; no verdict field; `record_layout.emitted` stays false. A precert's key comes from the leaf TBS | done 2026-11-16; Sphinx 2000 leaves mostly P-256 with a later RSA-2048 minority; Sabre 2000 leaves all RSA-2048. Fixed-width shards remain `cl.leaf-corpus` |
| `cl.leaf-corpus` | owner decision 2026-11-15; emitm `gpu_leaf_scan.py` handoff format (via ctspy and the coordinator); key extraction is asn1core's: `asn1core.keys.key_material` (asn1core c089aa8, row `dk.key-material`) gives fixed-width x and y (32, 48 or 66 octets), the compressed flag and y parity, and RSA n and e. It is called with `lenient=True`, so a negative RSA modulus (Microsoft's 512-bit "Root Agency") is read and recorded as a defect, not refused. Point-on-curve checking is sigwire's, not asn1core's | [ ] | `leafcorpus.write_shard` in `certledger/leafcorpus.py` (planned); census half is `cl.leaf-census` | `tests/test_leaf_corpus.py::test_a_shard_round_trips_and_its_meta_counts_every_curve` (to be written). The record is 48-byte x, 48-byte y, curve_id, flags, source_len and source, deduplicated by SPKI and point. Shards fall back to concatenated PEM, and each has a `.meta.json`. Still open: curve_id values, flags, shard size, source encoding, and how a 32-byte P-256 coordinate sits in a 48-byte field | census landed (`cl.leaf-census`); fixed-width layout still waits on the owner |
| `cl.leaf-shard-meta` | owner decision 2026-11-15; emitm's handoff provenance list (collected_at, logs[], segments[], curve_counts, total_leaves, distinct_keys, tool and version); emitm's data-directory rules (written once and superseded, never overwritten; hashes before names; hashes and counts only), its README naming a `.meta.json` per segment without defining fields | [x] | `leafmeta.validate` and `leafmeta.render` in `certledger/leafmeta.py`; `docs/leaf-shard-meta-1.md` | `tests/test_leaf_meta.py::test_each_malformed_or_overclaiming_meta_is_refused_without_raising` (27 cases, including a verdict field riding along, a shard named but not hashed, a command missing from the tool, an unlisted log, a partial segment claiming complete, counts that do not sum to distinct_keys, and unscreenable keys in a records shard), `::test_a_pem_shard_of_unscreenable_keys_says_so_and_validates`, `::test_the_example_in_the_schema_document_validates`. Schema name `certledger.leaf-shard-meta/1` proposed by certledger and awaiting ratification; it does not depend on the record layout, which stays with the owner | plan 2026-11-15, schema done 2026-11-15 |
| `cl.leaf-coverage-grade` | owner decision 2026-11-15; `certledger.coverage-index/1` (`cl.coverage-index`); the screener reads P-384 only | [x] | `leafcoverage.grade` in `certledger/leafcoverage.py` | `tests/test_leaf_coverage.py::test_a_verdict_carries_its_curve_counts_and_never_covers_an_unscreened_curve`. Coverage is graded per issuer, log, window and curve; an unwalked range or an unscreened curve is never "no weak keys"; no verdict about any key is stored in certledger (findings go to keyproof after disclosure) | done 2026-11-16 |

## Local reader, 2026-11-16

The service in `PLAN.md` ("Public surface") is the goal: a crt.sh-shaped reader whose every
answer carries its state and its receipts. A public hostname stays behind `cl.aup-review`,
`cl.claims-discipline`, `cl.multi-path` and `PLAN.md` open decision 4 (publish absence only
after a full walk of every usable log). The harvest on disk is a stored prefix of eleven
logs, none of them complete. The finish line that can be reached on that prefix is a
loopback reader.

**Done looks like this:**

1. `cl.query-index` is closed. A sqlite file indexes the stored prefix by TBS identity, issuer SPKI hash, subject SPKI hash, serial and DNS name. Each row is a pointer (`log_slug`, leaf index) back to the stored leaf. The index holds no certificate bytes.
2. `cl.query-cover` and `cl.query-answer` are closed. Coverage comes from the preserve cursors. `may_claim_absent` is false on every answer. An empty answer over a stored prefix is grade `none-seen-partial`. An empty answer over no stored prefix is grade `not-in-stored-prefix`. String values in the document do not contain "absent", "not issued", "not in the log", "not found" or "all certificates". The field name `may_claim_absent` is the control that records the refusal, and its value is false.
3. `cl.query-local` is closed. A process bound only to 127.0.0.1 or ::1 serves `GET /entry/{identity}/logs`, `GET /ca/{issuer-spki-sha256}/issued`, `GET /name/{dns-name}`, `GET /spki/{subject-spki-sha256}`, `GET /serial/{hex}` and `GET /logs`. The body is `certledger.query-answer/1`. Any other bind address is refused. The process does not fetch.
4. The named tests pass. One identity taken from a synthetic shard is returned by the loopback server with grade `observed` and `may_claim_absent` false.

Reached 2026-11-16. The rows below are closed. A 100-leaf prefix of Sectigo Tiger2026h1, indexed at `CERTLEDGER_DATA/query/prefix-sample.sqlite`, answered on 127.0.0.1: the stored identity came back `observed`, and an identity outside that prefix came back `none-seen-partial` with `may_claim_absent` false. `cl.query-aggregate` adds `GET /aggregates` over the same prefix: issuer role, last DNS label, subject organization and country. `cl.query-key-usage` adds `/usage/<bit>`, `/eku/<purpose>`, `/filter/subordinate-ca` and `/filter/code-signing` on that reader, and the same counts on the rollup. `cl.query-leaf` opens one of those hits: `/leaf/<log_slug>/<leaf_index>` returns the signed certificate's names, validity, serial, DNS names, and key usage. `cl.retention-admin` adds `GET /admin` and `POST /admin` on that reader. The page edits which classes, purposes and domains the local store keeps, for how many days, and whether the rest is a sample or a lookup pointer. Saving writes `retention.json` beside the index and does not delete stored bytes. The full stored prefix is what `tools/query_index.py` and `tools/query_rollup.py` read; those runs are separate from these rows because the harvest is still being written.

A finished tree, a second vantage, a public hostname and an absence claim stay outside this done. `cl.aup-review` remains the gate on the first public release.

The on-disk contract is `certledger/queryschema.py` (`certledger.query-index/1`). `leaves` holds `log_slug`, `leaf_index` (the log index; a tile leaf's index is `tile_index * ctspy.tiles.FULL_WIDTH + position`), `identity`, `entry_type`, `issuer`, `issuer_authenticated`, `subject_spki`, `serial`. `names` holds the DNS SANs from `names.names_of` on the signed certificate. A tile x509 issuer is filled only when `issuers/<fingerprint>.der` hashes to `chain_fingerprints[0]`, and that edge stays unauthenticated. A preserve cursor is a budget, so `cl.query-cover` keeps `complete` false.

| Id | Spec | Status | Where | Evidence | Milestone |
|---|---|---|---|---|---|
| `cl.query-schema` | PLAN.md "Public surface"; trust model I5 (no single path supports absence) | [x] | `queryschema.forbidden_strings` in `certledger/queryschema.py` | `tests/test_query_schema.py::test_string_values_are_scanned_and_the_absence_flag_stays_false` | local reader, 2026-11-16 |
| `cl.query-index` | as `cl.query-schema`; RFC 6962 section 3.1 (the chain in `extra_data` is unsigned); static-CT issuer fingerprints | [x] | `queryindex.build_index` in `certledger/queryindex.py`, `tools/query_index.py` | `tests/test_query_index.py::test_a_shard_indexes_identity_issuer_and_name_without_storing_the_certificate`. Identity, issuer SPKI hash and DNS name are indexed; every stored blob is 32 bytes; a tile issuer file is accepted only when its SHA-256 is the fingerprint, and that edge stays unauthenticated | local reader, done 2026-11-16 |
| `cl.query-cover` | preserve cursors `certledger.preserve-cursor/1` and `certledger.preserve-tiles-cursor/1`; trust model I5 | [x] | `querycover.coverage_from_cursors` in `certledger/querycover.py` | `tests/test_query_cover.py::test_a_cursor_is_a_partial_prefix_and_never_a_complete_tree`. `next_index` equal to `tree_size` is still `complete: false` and `may_claim_absent: false` | local reader, done 2026-11-16 |
| `cl.query-answer` | PLAN.md `/entry/{tbs-hash}/logs` and `/ca/{spki}/issued`; `cl.host-evidence` grades | [x] | `queryanswer.answer_identity` in `certledger/queryanswer.py`; `docs/query-answer-1.md` | `tests/test_query_answer.py::test_an_empty_answer_over_a_stored_prefix_is_none_seen_partial`. Grade is derived. An empty answer over a stored prefix is `none-seen-partial`. A caller-supplied `may_claim_absent: true` is forced false | local reader, done 2026-11-16 |
| `cl.query-local` | PLAN.md "Public surface"; Model I1 (the reader does not fetch and does not read ambient trust) | [x] | `queryserve.listening` in `certledger/queryserve.py`, `tools/query_serve.py` | `tests/test_query_local.py::test_loopback_returns_the_indexed_identity_and_refuses_another_address`. 127.0.0.1 returns the indexed identity with grade `observed`. An empty identity is HTTP 200 and `none-seen-partial`. Any other bind address raises `CertLedgerError` before a socket is created | local reader, done 2026-11-16; public release stays on `cl.aup-review` |
| `cl.query-aggregate` | PLAN.md "Public surface"; trust model I5; DNS names from `cl.names` | [x] | `queryrollup.rollup` in `certledger/queryrollup.py`, `tools/query_rollup.py`, `docs/query-aggregate-1.md`; `GET /aggregates` on `certledger/queryserve.py` | `tests/test_query_rollup.py::test_a_root_and_an_intermediate_are_counted_apart`. Issuer rows split self-issued `cA` certificates from intermediates. `by_tld` is the last DNS label. Subject organization and country are counted from the same parse. `may_claim_absent` stays false. Common names are not indexed | local reader, done 2026-11-16 |
| `cl.query-key-usage` | PLAN.md "Public surface"; key usage and extended key usage as `certledger/keyuse.py` reads them off the signed certificate | [x] | `keyuse.usage_of` in `certledger/keyuse.py`, `usage_flags` in `certledger/queryschema.py`, `certledger/queryindex.py`, `certledger/queryanswer.py`, `GET /usage`, `/eku` and `/filter` on `certledger/queryserve.py`; counts on `certledger/queryrollup.py` | `tests/test_key_usage.py::test_subordinate_ca_and_code_signing_are_separate_filters`. `subordinate-ca` is `cA` and `keyCertSign` on a certificate that is not self-issued. `code-signing` is the codeSigning purpose. `anyExtendedKeyUsage` is not that purpose. `may_claim_absent` stays false | local reader, done 2026-11-16 |
| `cl.query-leaf` | PLAN.md "Public surface"; a hit's `log_slug` and `leaf_index` name one stored leaf | [x] | `leafview.view_leaf` in `certledger/leafview.py`; `GET /leaf/<slug>/<index>` on `certledger/queryserve.py` | `tests/test_leaf_view.py::test_a_filter_hit_opens_the_stored_certificate`. The body is the signed certificate's names, validity, serial, DNS names, and key usage. `may_claim_absent` stays false. A precertificate contributes the TBS fields the log signed | local reader, done 2026-11-17 |
| `cl.retention-admin` | local store policy for the harvest prefix; trust model I5 (one path, no absence) | [x] | `retention.form_to_policy` in `certledger/retention.py`, `docs/retention-1.md`; `GET /admin`, `POST /admin` and `GET /admin/check` on `certledger/queryserve.py` | `tests/test_retention.py::test_the_admin_page_saves_a_policy_and_refuses_another_site`. The page edits classes, purposes, domains and how long each is kept. `include_sans` defaults to true, so a domain matches a subject alternative name as well as the subject common name. The strongest rule wins, and a lookup pointer does not weaken a class kept as bytes. Saving writes the policy file and does not delete stored bytes. `may_claim_absent` stays false. A post from another origin is refused | local reader, done 2026-11-17 |
| `cl.ops-status` | operator controls beside the loopback reader; trust model I5 (one path, no absence) | [ok] | `opsstatus.save_controls` in `certledger/opsstatus.py`, `docs/ops-status-1.md`; `GET /admin/status`, `POST /admin/status` and `GET /status` on `certledger/queryserve.py`; `--status` on `tools/query_serve.py` | `tests/test_ops_status.py::test_save_and_load_round_trip_and_a_bad_slug_leaves_the_file`, `tests/test_ops_status.py::test_a_pause_does_not_appear_on_the_public_document`, `tests/test_ops_status.py::test_the_public_document_stays_incomplete`, `tests/test_ops_status.py::test_the_admin_page_saves_a_pause_and_refuses_another_origin`, `tests/test_ops_status.py::test_aggregate_counts_show_on_status`, `tests/test_ops_status.py::test_pages_omit_forbidden_phrases`. A pause is a record the harvest does not read. Saving does not delete stored bytes. The public document omits the pause. `may_claim_absent` stays false and every log stays `complete: false` | local reader, done 2026-11-17 |
| `cl.ca-tree` | stored chains as a CA forest on the loopback reader; trust model I2 (a chain edge is not a trust decision) and I5 (one path, no absence) | [ok] | `catree.tree_from_catalog` in `certledger/catree.py`; `GET /cas/tree` on `certledger/queryserve.py`; `--catalog` on `tools/query_serve.py` | `tests/test_catree.py::test_a_signed_edge_nests_the_child_under_the_parent`, `tests/test_catree.py::test_a_chain_asserted_edge_is_labelled_chain_asserted`, `tests/test_catree.py::test_a_parent_outside_the_catalog_stays_on_the_child`, `tests/test_catree.py::test_a_cycle_does_not_recurse_forever`, `tests/test_catree.py::test_may_claim_absent_is_false`, `tests/test_catree.py::test_the_html_page_nests_the_child_and_omits_forbidden_phrases`. One SPKI is one node. A root is a CA whose issuer was not in the stored chains. A parent named only by a chain stays on the child as outside the tree. `may_claim_absent` stays false. The reader stays on loopback | local reader, done 2026-11-17 |
| `cl.reissue-cadence` | same issuer, same DNS name, two `x509` certificates; the gap is the leaf's log timestamp and the certificate `notBefore`. Trust model I5 | [x] | `reissue._pair` in `certledger/reissue.py` lists the pairs and `reissue._gap` subtracts. `leaves.timestamp_ms` and `leaves.not_before_ms` are written by the index build (`certledger/queryindex.py`, already present before this row). `certledger/timeslice.py` closes a window on each log's own merge delay and is unchanged | `tests/test_reissue.py::test_a_pair_reports_the_gap_between_log_timestamps` (a same-log pair reports later minus earlier for both clocks, None where a side is unstamped; a different-log pair reports no gap; three certificates stay a count). `may_claim_absent` stays false. Document schema is now `certledger.reissue/2`; the index schema is unchanged | done 2026-12-02 |

Reissuance cadence is the time between those two certificates. `GET /reissue` can list the pairs. It does not report the gap yet. A newly built index stores `timestamp_ms` and `not_before_ms`, and `certledger/timeslice.py` closes a window on each log's own merge delay. The pair list still does not subtract those timestamps.

Measured 2026-11-17 from the preserve cursors and the first and last stored leaves. The query index holds the first 10,000 leaves of each of the eleven logs (110,000 rows). Inside that window, 1,766 pairs share a log. The median gap is 1,823 leaves and the widest is 9,792, which is still inside the same 10,000. On DigiCert Sphinx2026h1 those 10,000 leaves run from 2024-07-18 to 2024-10-29. The shards go further and are not in the index: Sphinx leaf 5,000,063 is 2024-12-27 (22 GiB), Wyvern leaf 10,000,063 is 2025-01-06 (45 GiB), Mammoth2026h1 leaf 1,690,111 is 2025-01-22. The eleven cursors sum to 158 GiB. `D:\data` had 1,369 GiB free.

The signed trees are the rest of the clock. Sphinx's verified head that day was tree size 1,100,493,968, so the stored prefix is the first 5,000,064. A larger `--max-entries` would keep walking into 2025 and 2026. `tools/preserve_beginnings.py` and `tools/preserve_tiles.py` do not read `retention.json`, so that walk still stores every certificate. The retention page decides what the reader keeps. It does not decide what the harvest writes. A newly built index row includes the log timestamp and notBefore. Applying the retention policy at write time, so a longer walk stores certificate bytes only where the policy says so, is what is still open. Until that write path exists, the cadence row is an index of the shards already stored.

## Why this ordering

`cl.ambient-trust`, `cl.peer-assert` and `cl.der-fidelity` come first because they are
the cheapest rows that remove a whole adversary: A2, the attacker who today needs only
an environment variable and no access to this code. `cl.multi-path` is deliberately late
- it needs a second vantage, which is money and not code - but note that until it lands,
**no absence claim is supportable**, so the service must not make one.

## What this project will not claim

CT cannot see unlogged issuance, and the October 2026 incident's own diagnostics
depended on chains that were never logged. Detecting that requires in-the-wild
observation, a separate dataset with separate costs. Until then the honest description is
"every TLS certificate that was logged, plus what has been revoked, and the delta between
them", and `cl.claims-discipline` exists to keep the marketing from outrunning that.

## Status, 2026-11-05 (phase 1 paragraph updated 2026-11-07)

**Phase 0 is done.** `cl.ambient-trust`, `cl.peer-assert` and `cl.der-fidelity` closed with the
tests named against them: 30 tests green under `pytest`, `ruff check`, `ruff format --check` and
`mypy --strict`, 97% coverage.

They run against live loopback sockets rather than mocks - a TLS server on 127.0.0.1 with a
throwaway CA, a listener where a configured proxy would have gone, and a second TLS endpoint on
127.0.0.2 so that a connection to the wrong address genuinely *succeeds* and can then be refused for
the right reason. `SSL_CERT_FILE` is pointed at a CA that would verify the server, because pointing
it at garbage would pass for an implementation that honoured it.

Two things learned while building it, both of which change how a control looks rather than whether
it exists:

- **`http.client` rather than `urllib` is what makes "no proxy" structural.** `urllib.request` reads
  `HTTPS_PROXY` unless handed an empty `ProxyHandler`; `requests` and `httpx` read it unless
  `trust_env=False`. `http.client` never consults the environment. A control that depends on
  remembering a keyword argument is a control that eventually gets remembered wrong.
- **Peer identity must be taken at the handshake.** `http.client` closes the connection once a
  non-keep-alive response is drained, so a receipt built after `read()` records "no peer" for a
  fetch that worked perfectly.

**Phase 1 was blocked on a decision, not on effort, and the decision was taken.** Its exit test needed
STH and checkpoint structures, which `PORTFOLIO.md` section 6 assigns to `ctspy`, then a Tier 2 project
with no code. `PORTFOLIO.md` decision 8 moved `ctspy` up and it was built; phase 1 then closed on it, with
`cl.key-pins`, `cl.sth-verify`, `cl.monotonic`, `cl.consistency`, `cl.inclusion` and `cl.receipts` each
pinned by the test named in the table.

**Phase 2 has started with the two rows that consume entries.** `entries.py` gives an Entry the identity
PLAN.md specifies - SHA-256 over the TBSCertificate - and it is tested on a prefix rather than a sample: 236
entries of Cloudflare Nimbus2027 whose root is proved consistent with the tree head the log signed under a
pinned key (`tools/corpus.py` writes `tests/fixtures/entry-corpus.json`; the fixture is 1.5 MB of bytes two
operators served). Those 236 entries establish **235 identities** - one certificate is in that log twice, and
two more certificates also appear in Sectigo Tiger2027h1 - so the row's claim is measured rather than
assumed. It is also smaller than the sentence implies: across 23 operational logs, the largest overlap
between two logs' *verifiable* prefixes was 2 certificates, because a prefix is a log's oldest content and
static-merge logs inherit disjoint sources. Cross-log duplication is real and rare in the part of a log a
monitor can prove anything about.

The CA graph over the same prefix draws 236 edges from 4 issuing keys, and **8 entries claim `cA=TRUE`** -
3.4% of the sample. That is one data point against PLAN.md's unmeasured Tier A cardinality, and nowhere near
an estimate for a half-year log whose signed head counts 750,513,740 entries (Xenon2027h1, 2026-11-06).

`cl.walk-budget` closed the same phase as a mechanism, and its content is three refusals rather than a loop.
A **short page is a cap, not the end of the tree**: Google answers 32 entries however many are requested
(measured here; RFC 9162 section 5.6 paragraph 8 permits it and v1's section 4.6 said the same), so the walk
learns the observed cap,
continues from the first index it did not receive, and stops only at the signed `tree_size`. A loop that read
a short response as exhaustion would report a 32-entry tree for a log whose captured head signs
872,937,158 entries, and its report would look complete. A **body that is not JSON, or JSON with no `entries`
array, is `UNREACHABLE` and not an empty range**: that distinction is all of I5's rule that a failed fetch
records the absence of a
fetch, and `document.get("entries", [])` is how a rate limiter's HTML page becomes "this log had nothing
there". And **completeness is a hash equality, not a count** - leaves 0..tree_size-1 whose Merkle Tree Hash
equals the signed root cannot be missing one, which is why one path can support an absence claim about
*position* while it can never support one about *content*.
`test_counting_entries_alone_never_declares_a_walk_complete` pushes one mutated leaf through every counter in
the report (right number of entries, right positions, no gaps, no failures) and only the root disagrees.

Two gap states came out of writing it wrong first. A position re-served with different bytes is `CONFLICT`,
which makes `complete` False even when the store happens to hold a whole tree: two versions of one position
is the state table's `DIVERGENT` case, and freezing is the prescribed behaviour. One entry whose base64 will
not decode costs exactly **one position** and the walk carries on - the first draft called that a conflict
too, which would have let a single malformed field freeze a healthy log. `may_claim_absent` answers False
unless the walk completed, and `test_no_absence_claim_survives_a_real_tree_size` runs it against Nimbus2027's
own accepted head, where two pages of real entries leave a gap of 872,937,094 entries and no index in that
tree can honestly be called absent.

Checking the citations against the record rather than trusting memory then corrected one claim made in that
same commit. RFC 9162 section 5.6 paragraph 9 **mandates** an empty `entries` array when skew leaves the log
with nothing in the requested range, and paragraph 7 makes a partial response a MUST where v1 only permitted
one. So `EMPTY_WITHIN_TREE` records two artifacts disagreeing - the accepted head and this response - rather
than a finding about the log, and the wording in `walk.py`, its test and this file was changed to match. The
state itself still earns its keep: an empty array is legal and is still not permission to call the walk
finished.

**Phase 2's exit criterion is not met, and closing the row does not change that.** "A walk of one live log
with its tree size matched against the log's own signed head" needs roughly 27 million requests at Google's
observed page size for this one log, and the fetcher that would issue them cannot run until the anchor
decision recorded in `AGENTS.md` and below is made by a named human. The heads in `tests/test_walk.py` are
signed by throwaway keys over production leaves, because no log will sign an arbitrary prefix on demand; that
makes the completeness *arithmetic* real and the *footing* synthetic, which is said here rather than in a
footnote.

**One phase 3 row landed early, because it is logic rather than infrastructure.** `states.py` is the section 8
table turned into code, and it needs nothing the fetch layer has to offer: it weighs artifacts that already
exist - accepted heads, walk reports, receipts, trust classes. The design decision is that **`assess` is the
only way to produce a state**. There is no argument that accepts `State.VERIFIED`, and `publishable`,
`supports_absence` and `alert` are derived rather than stored, because the way this fails in practice is not a
crash but a reporting layer that sets the field directly and gets it wrong quietly.

The precedence has two orderings that are decisions rather than facts, and each is defended in the module.
`UNREACHABLE` outranks `UNAUTHENTICATED`: a failed handshake also means the endpoint went unvalidated, so if
unauthenticated ranked higher, every timeout in the fleet would be reported as a possible interceptor and the
report would stop being believed when a real one appeared. `STALE` outranks `VERIFIED` even when the content
is corroborated by two classes, because the property at issue is currency and the only way to guarantee a
stale tree is never presented as current is to make staleness destroy the publishable state instead of
annotating it.

Two rules cost the most to encode and are the ones with tests attached. **"Never silently downgrade"** is
implemented as a cap, not a drop: a path that cannot prove its endpoint contributes no corroboration - so two
paths where one is unauthenticated reach `SINGLE_PATH`, never `VERIFIED` - and it raises an alert, because
*that* path disagreeing is what A2 looks like from inside this process, and the honest statement is "we cannot
tell whether the log equivocated or someone intercepted us". **"A freeze survives good news"**: a divergence
or a key change freezes publication, a later corroborated pass stays unpublished while the freeze is active,
and lifting it takes a `HumanDecision` naming a person and a date - refused when the name is blank, the note
too short to audit, or the timestamp has no zone. Clearing lifts the freeze and deliberately does not change
the state, so a `DIVERGENT` observation is never rewritten afterwards.

`test_a_gapped_walk_over_production_entries_supports_no_absence` composes this with the walk on the captured
Nimbus2027 bytes: the same log, the same head, the same single path - one pass with a gap refuses the absence
claim, the resume that closes the gap permits it. Nothing about the log changed between the two calls, only
what has been read of it, which is the entire content of I5.

What this row does **not** close: the phase 3 wiring of these states into a UI, and producing
`UNAUTHENTICATED` from DANE or DNSSEC failure. Here `authenticated` is an input the caller sets from what the
path itself validated; making that determination requires a DANE lookup in `namespy`. That project **is**
implemented - codec, iterative resolver, opt-in DNSSEC validation, DoT and DoH - and this document previously
said it "does not exist yet", which was wrong and is corrected here. What it lacks is the validation path: TLSA
is present as a record type (`namespy/enums.py:260`; RFC 6698 section 2 defines the record, section 7.1 assigns it type 52) and nothing consumes it as DANE. The
state, and everything it forbids, is in place for when it does.

Two rules came out of the measurement and are now load-bearing in the code. A precert entry is attributed to
the leaf's `issuer_key_hash`, never to `chain[0]`: across 494 production precerts in five logs, 173 had a
Precertificate Signing Certificate first in their chain, and the corpus contains 13 such entries, each of
which the graph must place under the real CA. And a precert entry's *identity* comes from the leaf's
`TBSCertificate` rather than the stored precertificate, because RFC 6962 section 3.2 paragraph 9 rewrites the
issuer and Authority Key Identifier of that stored copy - keying on it would split one certificate into
several identities, which is the failure this row exists to prevent. Both are documented in
`ctspy/docs/interop.md`, which also records the two wrong answers held before these were right.

What the corpora do not settle: no entry in the prefix corpus embeds an SCT list, and none of the 53
SCT-bearing entries across the three windows has a twin logged under a different `TBSCertificate` spelling, so
folding one issuance's two spellings together remains untested on production bytes. What they *do* settle is
the shape of that gradient, because a third window at 25% depth separates a step from a slope: below the start
of the tree, **every logged certificate embeds SCTs** - 30 of 30 at 25%, 23 of 23 at 50%, 10 of 10 in the
Google log - while none of the 116 logged certificates in the prefix of the same log does. The change lands
somewhere between position 235 and 25% depth and then holds; the *why* is left unestablished rather than
narrated. A *completed* live walk remains gated on `cl.multi-path` and the
anchor decision.


## What is left, and what is blocking it

Six obligations remain open, and most of them wait on a decision or a dependency rather than on code. The
distinction matters: an obligation blocked on a decision has to say which decision and who makes it, or it
quietly becomes a permanent gap dressed as backlog.

| Obligation | Why it is not closed | What would close it |
| --- | --- | --- |
| `cl.multi-path` | Needs two paths with genuinely different properties, and the second vantage point costs money. A second query through the same resolver is not an independent witness, so a test written now would be theatre. | A configured second vantage - another network, another resolver - then `acquire/fanout` separating *refused on both* from *answered differently*. |
| `cl.dane` | DANE records live under DNS names, and `namespy` owns TLS and DNS names; a name layer built here would be a second one to keep honest. Still needs the anchor decision as well. | `namespy` exposing a DANE lookup, consumed behind the same state gate as everything else. |
| `cl.keyproof-consume` | Nothing in the workspace produces a `keyproof` artifact: `keyproof/` is a plan directory with no package. Consuming something that does not exist fixes its shape by accident. | The artifact, then `verify/denylist` makes an assertion unusable when its SPKI hash is listed. |
| `cl.self-transparency` | Largely wiring - `heads.py` already keeps a monotonic head store, and a checkpoint store is that discipline pointed at our own tree - but it needs somewhere to publish, which is infrastructure, not code. | Our own checkpoint served and mirrored elsewhere, with a test that a locally tampered checkpoint is caught by the mirror. |
| `cl.aup-review` | What we may fetch and republish is a contractual question about the log-list inclusion policy. No test can answer it. | A recorded review with a date, and the fetch layer's retention behaviour written to match what it concludes. |
| `cl.claims-discipline` | The discipline is enforced in code and tests - nothing claims "all certificates" - but the operator-facing copy has not been read against it by a person. | A copy review, recorded with who did it and when. |

Two of the six wait on the workspace rather than on this project: `cl.keyproof-consume` needs `keyproof`'s
artifact and `cl.dane` needs `namespy`. Neither should be invented ahead of its wave - writing a consumer for
an artifact that does not exist yet decides its interface by guesswork, which is what `PORTFOLIO.md` section 7
exists to prevent.

One thing the retraction has already paid for. `tools/corpus.py` had captured prefixes only, on the belief that
no log serves an inclusion proof by hash; every log asked has since served one that verifies (see
`ctspy/docs/interop.md`). The tool now asks it: `--prove-only` binds each peer entry to the head stored in that
peer's own block, after re-verifying that head against the key beside it, and the two Sectigo entries in the
corpus carry audit paths that `tests/test_entries.py` re-derives offline through `HeadStore.verify_inclusion`.
That gives `cl.inclusion` its first production anchor and turns the cross-log half of `cl.dedupe` from
positional matching into proved inclusion. It also caught a bug of its own: a leaf hash must be
percent-encoded in the query string, because the `+` in one of the two arrived as a space and the log answered
400 - a refusal that reads exactly like an endpoint that does not work.

## Known costs

Google's half-year Xenon2026h2 signed `tree_size` 3,024,195,456 at 2026-11-06T13:02:46Z
(`tests/fixtures/production-sth.json`, signature verified offline under the key in `tests/fixtures/log-pins.toml`),
and Xenon2027h1 signed 750,513,740 at 2026-11-06T19:45:53Z (`tests/fixtures/midwindow-corpus.json`), so entries and
certificates are different counts by design. Later heads not kept in the repository read Xenon2027h1 751,798,397
and Argon2027h1 900,273,683. An earlier "about 242 million" figure had no head, log or tree_size behind it (it
first appears in the initial commit, e3b445b) and was deleted rather than reconciled (`cl.reconcile-242m`).
Per-log rate limits and whether public
archives
cover every currently usable log remain unmeasured; each is a phase-2 blocker rather than a footnote, and
`TRUST-MODEL.md` section 11 tracks them. The cardinality of the `cA=TRUE` layer is no longer one of them, and
what it turned out to be is that the question needed a second sample from the same log. `cl.cag-graph` measured
8 CA entries and 4 distinct issuers across a verified 236-entry Nimbus2027 prefix, recorded as "a ratio, not an
estimate". `tools/corpus.py --window` then proved a 64-entry slice at the midpoint of **that same log**: 0 CA
entries and **17 distinct issuers**; a third slice at 25% depth of the same log gives 6, so the count ramps
with depth - 4 at the start, 6 at 25%, 17 at 50% - rather than jumping once, though three points on one log
describe a direction and not a slope. Same operator, same log, same issuance population, with position the only
thing that differs - so the 4 measured how a log begins and could not be quoted as the size of the CA layer,
and the hedge attached to it was carrying far less than it appeared to. A second window at the midpoint of
Google's Xenon2027h1 corroborates the direction (20 issuers) but is not the controlled comparison, because
there operator and log change along with position; `tests/test_midwindow.py` keeps the two in separate tests so
a confounded number cannot be pooled with a clean one. Both samples are small - 64 and 236 entries out of
hundreds of millions - and no rate is claimed from either. Google answers 32 entries per
`get-entries` request however many are asked for (RFC 9162 section 5.6 paragraph 8 permits this), which sets
the walk's request count - and **the page size is per operator, not per protocol**: measured 2026-11-05 by
asking one log per operator for 4,096 entries, **Google and TrustAsia serve 32 while Cloudflare, DigiCert and
Sectigo serve 256** (the sweep is recorded in `ctspy/docs/interop.md`). Nimbus2027 is a Cloudflare log, so its
**877,250,294**-entry head is roughly **3.4 million requests**, while the same arithmetic on a Google half-year
(Xenon2027h1, 751,798,397 entries at 32) is **23.5 million**. Two figures sat on this line before that
measurement: about 7.6 million, which followed from neither input, and then 27.4 million, which divided a
Cloudflare tree by Google's page size. Both were arithmetic done on remembered constants.

`INCIDENT-CT-FORENSICS.md` records what happened when a real incident — the eMudhra intermediate key
compromise — was put to this tooling, and it settled two things that any future forensics ask has to live
with. A v1 tree leaf commits to the log's own submission timestamp, so a leaf hash is not computable from a
certificate: `get-proof-by-hash` proves possession of an entry you already have and can never answer "does
this log hold this certificate", which means an issuance question is answerable only from a store and not
from logs. And no anonymous bulk CT archive was reachable from here, so the walk's cost is not avoidable by
downloading instead.

## Captured ideas, not yet obligations

Recorded here so an idea does not rot in a conversation. Nothing below has an obligation id, and none should get
one until it has an owner and a decision attached - inventing an id is how a wish becomes fake backlog.

### Notifying subscribers about certificates for their hostnames

The shape people asked for: a user registers `example.com` and is told when a certificate appears in CT whose
identifiers fall under it, subdomains included. Two observations first, one encouraging and one not.

**Encouraging: the expensive part is the backfill, not the watching.** Monitoring a log means tailing past the
head it last showed us, and the fleet moves slowly relative to its size - one `ctspy` sweep watched a head go
from 3,024,290,326 to 3,024,290,413, which is 87 leaves across the whole round. Against a 537-million-request
backfill (`HARVEST-PLAN.md`), the steady-state cost of *keeping* an index current is a different order of
magnitude. A service that starts after the backfill is nearly free to run; getting to that point is the whole
bill.

**Not encouraging: this is not an empty space.** `PORTFOLIO.md` section 10 already records CertSpotter as alive
and priced at $15, $100 and $500 a month, with the limitation that it is *domain-scoped monitoring, not an
analysis surface*. So the demand is proven and the competition is live. What a substitute could add is the
thing nobody else attaches to a notification: **coverage and proof.** "This certificate matched your domain, it
is in log L at index I, here is the audit path under the head we journalled, and here are the logs we were not
able to read this hour" is a different product from an email with a hostname in it. The CA-scoped variant is
the one incident response actually wants - "tell me about anything issued by *these* key hashes" - which is
exactly the eMudhra query, needs no domain semantics at all, and reuses `issuer_key_hash` as the match key.

The questions to settle before this becomes anything:

1. **Does a subscriber have to prove control of the domain?** This is the load-bearing one, and the feature's
   value and its harm are the same property. CT data is public, but *aggregated, pushed notification* is a
   discovery channel: it tells the subscriber the moment an internal hostname like `vault-db.corp.example.com`
   gets a certificate, and it tells us - and their mail provider, and any proxy in between - that hostname too.
   Options run from "anyone may watch any name" (CertSpotter's posture) through a DNS-01 style control challenge
   to "watch only the registrable domain you proved". A wrong default here cannot be walked back after the first
   person is harmed by a notification we sent them.
2. **What does a match mean?** SANs only, or the common name too; `*.example.com` versus `example.com` versus
   every subdomain; which public-suffix list version decides where `example.co.uk` begins; IDNA and case
   folding. Every one of these has a defensible answer and a silent way to be wrong, and a subscription that
   silently under-matches is worse than no subscription because the user believes they are covered.
3. **Absence has to stay graded.** "No certificates matched your domain this week" is an absence claim over the
   logs we actually read, so it needs the `GapState` accounting beside it - and this is the copy most likely to
   overstate, because it is addressed to a paying customer who asked to be told. `cl.claims-discipline` applies
   to notification text with more force than it applies to a dashboard.
4. **One certificate, one notice.** The same certificate reaches several logs, and static-merge logs hold a leaf
   per submission, so de-duplication has to happen on identity (`TBSCertificate` digest, per the lesson in the
   CA-graph section) before anything is emailed.
5. **Retention and policy.** Storing subscribers' domains and their match history, and republishing log content
   in email, is squarely inside the question `cl.aup-review` has not answered yet.

**Dependency, stated plainly:** tailing is still fetching, so this waits on the same fetch layer and anchor
decision as everything else live. It cannot be built around `tools/corpus.py`, and pretending otherwise would
mean shipping a monitor whose transport policy was chosen by whichever HTTP client got imported.

## Not on this list, and why

Four things are deliberately absent, and each is absent for a reason that would break something else if it
were closed anyway.

- **The fetch layer** - transport policy, retries, rate-limit accounting, anchors and pins. It is missing by
  decision, not by oversight: `walk.py` takes a `Fetcher` seam that is a function, so the anchor question
  lands in one place instead of being answered implicitly by whichever HTTP client got imported. Answering it
  requires a named human to record what is trusted and where the pins live; until then the capture in
  `tools/corpus.py` stays a script, and a script is honest about being one.
- **Proofs for an arbitrary window of entries.** This bullet used to read "middle-window entries cannot be
  tied to a tree hash, because no deployed log serves inclusion-by-hash". That claim is retracted - asked at
  the endpoint RFC 6962 section 4.5 defines, every log served a path that verifies - and the corpus now acts
  on it: `tools/corpus.py --window` proves each entry in its slice into the tree individually. What remains
  unrepresented is the *span* rather than the kind: one 64-entry slice at the midpoint and a 236-entry prefix
  say nothing about the hundreds of millions of positions between them, and that is a choice about capture
  size, not a limit the deployment imposes.
- **A persistent entry store.** `EntryStore` is in-process and fine at 236 entries, and wrong at the 750
  million and more a half-year log holds (Xenon2027h1's signed head, 2026-11-06). Persisting it is a real decision about retention and about what may be
  republished, so it waits for `cl.aup-review` rather than guessing at storage technology now.
- **SCT-aware deduplication.** SCT parsing lives in `ctspy`, and folding two spellings of one issuance
  together needs an entry carrying an SCT list *and* a twin logged under the other spelling. The middle windows
  supply the first - 53 logged certificates across three windows carry SCT lists, where none of the prefix's 116
  do - and no twin: every identity in every window is distinct. `EntryStats.sct_bearing` keeps that a number to
  check rather than a case quietly assumed away, and the window tests fail loudly if a future capture finally
  produces the collision.

### Certificates that fail a structural test

`docs/weak-certificates.md` (2026-11-17) is the research note, not an obligation.
The eMudhra intermediates of October 2026 are the worked example: eight P-384
keys whose private scalars were smaller than 256, recoverable from the public key,
cross-signed so a block has to be keyed by subject public key, and absent from the
logs for the year and a half they were weak. Unlogged issuance stays invisible.

The retention consequence, when a detector exists: a certificate that fails one of
those tests is kept as bytes with no expiry, and it outranks a sample, a pointer,
and a day limit. An entry the reader cannot frame is a different pile: the retention
default keeps ten percent of those bytes for 90 days, newest first, and at most 4 GiB.
A submission a log does not append is not an entry. The subject-public-key index is kept even when the certificate
bytes are not, because shared factors and a compromised-key list published later
both refer to keys already logged. Until that detector exists, the admin page's
existing "keep the certificate" classes are the part of that table we can apply.
`GET /keys` is the first count: subject public keys shared by more than one
certificate, keyed by the first 8 bytes of the SHA-256, with the same certificate
in several logs left out of that count.

## Board projection

`py sdk-forge/sync_roadmap.py --project certledger --check` projects the obligation table onto GitHub issues,
collected on Project V2 **#4 "Protocol SDK portfolio"**, the only board. Read with `gh project item-list 4`
on 2026-11-07: **6 items** from this repository, all in Backlog and all `status:unimplemented` - one per open
row (`cl.multi-path`, `cl.keyproof-consume`, `cl.dane`, `cl.self-transparency`, `cl.aup-review`,
`cl.claims-discipline`). The table holds 19 rows and 13 of them read `[x]`, so six filed issues against
nineteen rows is the projection working as intended rather than a gap.

Note the shape difference from the other projects: status cells here are bare `[x]` and `[ ]`, not
back-quoted, and there is an Evidence column. Anything that counts statuses by pattern has to know that, or
it will read nineteen obligations as unimplemented and report drift that does not exist. That is the trap a
counting script falls into, not the trap this matrix has.

A dated snapshot, not a live count. The board is the live view; this file, and `TRUST-MODEL.md` behind it,
are the source of truth.
