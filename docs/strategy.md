# Dependency strategy

## Runtime dependencies and why each is here

- **`asn1core`**: trust model I3 forbids verifying a signature over anything but the stored original octets, and the
  codec available before it discarded them. Parsing is asn1core's and nothing else may be added.
- **`ctspy`**: the Merkle layer, tiles and checkpoints.
- **`cryptography`**: the TLS handshake and the signature primitives for log signatures.
- **`pkix`** (sibling path, added 2026-11-13, decided in PORTFOLIO.md section 9 item 15): for one row,
  `cl.dane-topmost-signed-by`.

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
