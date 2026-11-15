# Dependency strategy

## Runtime dependencies and why each is here

- **`asn1core`**: trust model I3 forbids verifying a signature over anything but the stored original octets, and the
  codec available before it discarded them. Parsing is asn1core's and nothing else may be added.
- **`ctspy`**: the Merkle layer, tiles and checkpoints.
- **`cryptography`**: the TLS handshake and the signature primitives for log signatures.
- **`pkix`** (sibling path, added 2026-11-13, decided in PORTFOLIO.md section 9 item 15): first for one row,
  `cl.dane-topmost-signed-by`; widened 2026-11-14 for the standards pass (below).

## Why `pkix`, and why it is enough

RFC 7671 section 5.2.3 paragraph 10 recommends that a client, when a "DANE-TA(2) SPKI(1) Full(0)" record is published
and no chain element matches it, check that the chain's topmost certificate "is signed by the provided public key and
has not expired". That is two questions about one certificate: does its signature verify under a bare
SubjectPublicKeyInfo, and is it inside its validity period at a given time. `pkix` already answers both
(`pkix.validity.check_signature_with_spki` over asn1core's stored `tbsCertificate`, `pkix.validity.check_validity`,
with named failures that keep "forged" apart from "this code does not verify that algorithm"), and it is the
portfolio's one home for certificate signature arithmetic, through `sigwire[verify]`. The standard library cannot
verify a signature, `asn1core` parses and does not verify, `cryptography` alone would mean writing a second
certificate-signature layer (algorithm table, RFC 9925 unsigned placeholder, key policy, PSS and EdDSA parameter
rules) that `pkix` has and tests against `cryptography`. certledger takes `pkix` and not `sigwire` directly because
`pkix` already does the certificate-level work and certledger already takes `asn1core`.

## What the dependency does not change

certledger decides no more about trust than before. `topmost_signed_by` answers the two checks the paragraph names and
reports `SIGNED`, `NOT_SIGNED`, `NOT_CURRENT`, `NOT_APPLICABLE` or `UNSUPPORTED`; it never walks a path, never decides
which keys or anchors are trusted (the owner's trust-anchor and key-pin question stays open), and never reads a clock
(the caller supplies `at`). `pkix` in turn needs `idnawire` and `sigwire[verify]`, which resolve from sibling checkouts
(`pyproject.toml`). `pkix` does not import certledger, so the edge `certledger -> pkix` adds no cycle.


## Wider use of `pkix`, 2026-11-14

The owner asked for the gaps against the standards to be closed "based on the standard, not our current limitation".
Several of them are certificate arithmetic the portfolio already keeps in one place, so certledger now calls `pkix`
for more than one row. Each use answers a question about bytes; none chooses what to trust:

- `cl.attribution`, `cl.attribution-chain-links`: `pkix.validity.check_signature_with_spki` (lenient on value defects since
  pkix ea70feb; `check_signed_data` only for a certificate that frames as BER alone) and `pkix.chain.may_issue`. Did this certificate's key sign that
  entry's stored TBS, and may a Precertificate Signing Certificate issue.
- `cl.sct-issuer-by-signature`, `cl.sct-verify`: `pkix.validity.check_signature_with_spki`, to pick the issuer by signature
  rather than by chain position.
- `cl.name-constraints`, `cl.profile-findings`: `pkix.names` and `pkix.extensions` parse constraints, names, basicConstraints
  and keyUsage the way the path builder does, so a finding here means the same as a refusal there.
- `cl.names-ulabel`, `cl.dane-reference-ids`: `pkix.identity` converts U-labels and builds reference identifiers (RFC 9525,
  RFC 7673).
- `cl.dane-ta-path`: `pkix.result.validate` walks the path from the leaf to the anchor that a DNSSEC-secure TLSA record
  named. This is the one use that validates a path. The anchor is the record's, the DNSSEC status is supplied by the
  caller, and `states.assess` still decides what may be published; certledger's own anchors and key pins stay empty
  until the owner decides them. PKIX-TA(0) and PKIX-EE(1) need a trust store certledger deliberately lacks, and stay
  unauthenticated.

Trust model I10 is kept in substance: `pkix` is the portfolio's own code, tested in its own repository, and no
third-party library decides an outcome. The owner may narrow any of these uses; each sits behind one module.
