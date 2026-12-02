# Weak certificates, and what a log walk can actually see

Status: research note, 2026-11-17. This is not an obligation and it does not add a detector.
It records which failures a stored Certificate Transparency entry can show, which it
cannot, and which of those objects the local store should keep with no expiry.

The retention page at `GET /admin` already keeps subordinate CAs, self-issued CAs,
code-signing certificates, and the domain watchlist as certificate bytes. Everything
else is a lookup pointer or a sample. This note is the argument for a third pile:
a certificate that fails a structural test is kept as bytes, indefinitely, and the
subject-public-key index is kept even when the certificate bytes are not. An entry
the reader cannot frame is not that pile. The retention default keeps a sample of
those bytes, newest first, under a few gibibytes.

One stored log is one path. A structural failure is a lead for a person. It is not
a published finding, and a certificate that passes every test on this page is not
thereby a good certificate. `cl.aup-review` remains the gate on publishing any of it.

## The category the eMudhra intermediates belong to

On 17 October 2026 a reporter signed the message "We have a problem here" under the
private keys of eight eMudhra intermediate certificates and sent that proof to the
root programs. The incident is written up at
<https://emudhra.we-have-a-problem.com/>, in Mozilla bug
[2083449](https://bugzilla.mozilla.org/show_bug.cgi?id=2083449), on
[oss-security](https://www.openwall.com/lists/oss-security/2026/10/20/1), and in
Chrome's note at
<https://blog.google/security/protecting-chrome-and-android-users-from-compromised-emudhra-intermediate-ca-certificates/>.
`TRUST-MODEL.md` already uses the incident as adversary A4.

The keys are the whole story. Dennis Jackson, confirming the report on bug 2083449,
recovered the eight private keys from the public keys alone. Each is a P-384 scalar
smaller than 256, so the private key is one byte and the other 47 bytes are zero.
A P-384 scalar is supposed to be a random integer of 384 bits. Trying the first 256
scalars, or a baby-step giant-step over that range, recovers the key. eMudhra's own
account on the same bug, reported by
[The Register](https://www.theregister.com/security/2026/11/12/disgraced-former-ca-emudhra-blames-buggy-script-for-hopelessly-weak-certificates/5309244)
and the
[Indian Express](https://indianexpress.com/article/technology/tech-news-technology/emudhra-security-incident-report-coding-error-key-findings-10959325/),
is that a ceremony on 30 April 2025 generated the keys on an HSM and a Python
wrap/unwrap script then read the unwrapped scalar back truncated. The keys that
were published were the truncated ones. The HSM is not the control. The certificate
does not say the ceremony was sound.

Six of the eight are TLS issuers and two are code-signing issuers, in a B series and
a C series. Sectigo cross-signed them from the AAA Certificate Services root, so
each key appears in more than one certificate. Chrome's CRLSet blocked the
subject-public-key hashes, which covers both the eMudhra certificate and the
Sectigo cross-sign in one entry. A block keyed by certificate, or by issuer name,
misses the other chain.

Two facts decide what a harvest can do with this class of failure.

The intermediates were not in the logs across the year and a half they were weak.
Google reported no TLS leaf chaining to the six TLS intermediates in Certificate
Transparency before the block. Mozilla's note on the bug says the same for the
intermediates themselves. A complete walk of every log we read would still have
missed them. On 22 October 2026 the incident site added two chains whose leaves
were never logged, specifically so a client that still trusted the intermediates
and did not enforce Certificate Transparency would complete the handshake. That is
the ceiling `TRUST-MODEL.md` already states: an unlogged certificate is invisible
here, and it is the certificate a non-browser client will accept.

Once a leaf signed by one of those keys does get logged, the entry is enough. The
public key is the evidence. [internetdata.io](https://internetdata.io/blog/emudhra-compromised-intermediates)
scanned about 36 million addresses from 20 to 25 October 2026 and found 12 servers
presenting a leaf signed by one of the eight keys. eMudhra had said those
intermediates issued no end-entity certificates, so those 12 are signatures under a
recovered key. One of them carries a notBefore of 24 October 2016, eight and a half
years before the intermediate that signed it existed. A log timestamp is when that
log accepted the entry (the timestamp in the signed certificate timestamp, RFC 6962
section 3.2). A notBefore years earlier than the issuer's own notBefore is visible
from the two certificates and does not require believing the log's clock.

The retention consequence is sharp. The object to keep is the key, not the
certificate that happened to carry it, and the object to test is every public key
we have ever seen, including keys that looked ordinary on the day they were logged.
A 90-day window on "everything else" throws away the corpus a later test needs.

## Five families a stored entry can feed

The families are ordered by what has to be retained for the test to be possible
later. Dates on Baseline Requirements rules below are the effective dates in the
change log of
[version 2.0.1](https://cabforum.org/uploads/CA-Browser-Forum-BR-v2.0.1.pdf).
A test applies the rule that was in force on the certificate's notBefore. Applying
today's rule backwards manufactures failures.

### 1. The private key is a function of the public key

These are decidable from one subject public key, or from the set of all of them.
The certificate bytes are the exhibit. The key is the index.

| Test | What it reads | Why it is in this list |
|---|---|---|
| Small ECDSA scalar | P-256, P-384, P-521 public key | The eMudhra keys. A scalar under 2^16, and cheaply under 2^32, is recoverable. One key, no corpus. |
| Debian weak keys | SPKI against the published blacklist | OpenSSL's predictable generator, CVE-2008-0166. The CA/Browser Forum's weak-key ballots [SC-059v2](https://cabforum.org/2023/07/14/ballot-sc059v2-weak-key-guidance/) and [SC-073](https://cabforum.org/2024/06/07/ballot-sc073-compromised-and-weak-keys/) tell CAs to reject this set. A log still accepts a certificate that carries one. |
| ROCA | structure of an RSA modulus | Infineon RSALib, CVE-2017-15361, Nemec et al. at CCS 2017. The public modulus is enough. |
| Close primes | an RSA modulus whose prime factors are close | Fermat factorization over a bounded number of rounds. Named alongside ROCA in those ballots. |
| Shared factors | every RSA modulus we have stored | Two moduli that share a prime both factor. Heninger et al., "Mining Your Ps and Qs", USENIX Security 2012. This is a batch job over the key index. It cannot be run on one certificate, and it cannot be run on a certificate whose modulus was discarded. |
| RSA size and exponent | modulus bit length, public exponent | Since 2013-12-31 the Baseline Requirements require at least 2048-bit RSA or P-256, P-384, or P-521, with a carve-out for some older roots. Section 6.1.6 requires an odd exponent of 3 or more. An even exponent, an exponent of 1, or a modulus under 2048 bits on a later subscriber certificate is a structural failure. |
| Known-compromised SPKI | hash of the subject public key | A list a person maintains, seeded from a cited disclosure. The eMudhra block works this way: eight keys, sixteen certificates. A future leaf that reuses one of those keys is the same incident. |

A hit in this family is kept as bytes, with no day limit. The miss is kept as a
key-index row, because the shared-factor test and the compromised-key list both
gain new members after the certificate was logged.

### 2. The same key in the wrong role

Reuse is normal. A renewal, a precertificate and the final certificate, and a CDN
that puts one key on many names, all share a subject public key. The index already
stores that hash (`subject_spki` on `certledger.query-index/1`). The suspicious
shapes are the ones that change the meaning of the key.

The stored prefix of 110,000 leaves holds 84,845 distinct subject public keys.
88 of those keys sit on more than one certificate (190 certificates). 20,985
other keys appear on more than one leaf only because the same certificate was
copied into more than one log. That second set is not reuse. `GET /keys`
(`certledger.key-reuse/1`) is the count. It is keyed by the first 8 bytes of
the SHA-256. In this prefix a 4-byte prefix already merges two unrelated keys,
and a 6-byte prefix does not. Eight bytes is the short key kept for a corpus
of a few billion keys: an accidental pair is rare, and a bucket that contains
two full hashes is a prefix collision, not a reused key.

- One subject public key on certificates whose issuers are different organisations,
  and the subjects are not the same operator. Cross-signs are the legitimate form
  of this and must be grouped by key. eMudhra's intermediates and their Sectigo
  cross-signs are one key each, two certificates. The catalog has to count
  certificates and count keys, or a block on the name misses the cross-sign.
- An intermediate key that also appears on an end-entity certificate. The holder of
  the end-entity copy holds the issuer.
- A key that is used for code signing and for TLS server authentication. The two
  purposes are different victims. The usage flags already distinguish them.
- A subject public key that shows up under hundreds of unrelated subject
  organisations. The threshold is a parameter, not a verdict. The row is the
  cluster, kept as bytes once it crosses the threshold, indexed by key before that.

Every subordinate CA is in this family whether or not it looks odd. `cA` and
`keyCertSign`, with a subject different from the issuer, is a second trust anchor
for every name it is allowed to sign. Trustwave's 2012 disclosure of a subordinate
issued for traffic interception is the older form of the same object: the
certificate was valid, and the damage was the unconstrained key. The filter
`subordinate-ca` already finds these in the stored prefix. They stay in the
"keep the certificate" class, with no expiry, including the ones that have issued
nothing yet. eMudhra's intermediates had issued nothing in the logs. That was not
a reason to drop them. It was the reason they were dangerous to the clients that
do not consult the logs.

### 3. The certificate contradicts its issuer or its profile

These need the issuer certificate, which the CA catalog is there to hold, or they
need only the leaf.

- notBefore earlier than the issuer's notBefore, or notAfter later than the
  issuer's notAfter. The 2016 notBefore on a leaf under an intermediate created on
  30 April 2025 is this test.
- A serial that cannot carry 64 bits from a CSPRNG. [Ballot 164](https://cabforum.org/2016/03/31/ballot-164-certificate-serial-number-entropy/),
  effective 30 September 2016, requires a positive serial containing at least 64
  bits of CSPRNG output. A short serial, or one serial repeated under one issuer
  across many certificates, is the signal. Entropy of a single serial cannot be
  measured after the fact. Length and repetition can.
- A SHA-1 signature on a subscriber or subordinate certificate issued after
  1 January 2016, the cutoff in that change log. WoSign's backdated SHA-1
  certificates are why notBefore is compared with the log timestamp and with the
  issuer, rather than trusted on its own.
- A validity period longer than the Baseline Requirements allowed on the day of
  notBefore. The cap has been 39 months, then 825 days from 1 March 2018, and it
  has been shortened again since. One constant applied to every certificate in the
  store is the wrong test.
- A wildcard in the label immediately left of a public suffix. Forbidden for
  issuance since 1 September 2013.
- An internal name or a reserved address in the subject alternative name, for
  certificates issued after 1 November 2015.
- `cA` set and `keyCertSign` clear, or `keyCertSign` set and `cA` clear. The
  subordinate-CA filter already refuses to treat the second of those as a CA.
  Both are still worth a row.
- `anyExtendedKeyUsage` on a certificate the issuer profile does not allow, and a
  certificate that asserts both code signing and TLS server authentication. The
  purpose list is already parsed. `anyExtendedKeyUsage` is its own purpose and is
  not code signing.

### 4. The name is the thing being attacked

A logged name is a fact about what some issuer signed. It is not a fact about who
operates the name.

- A watchlist name, which the admin page already keeps as bytes. Package and
  distribution hosts are the seed because a certificate for those names is a
  software-supply path, the same reason the eMudhra write-up spends its time on
  `git` and `curl`.
- A subject alternative name that the subject common name does not repeat, once
  the retention option to consult subject alternative names is on. Clients match
  the subject alternative name. A watchlist that reads only the common name misses
  the name the handshake uses.
- A name the issuer has never signed before, under an intermediate that has never
  appeared before. First use of an intermediate is the moment an eMudhra-shaped
  key would become visible, if the leaf is logged at all.
- Mixed-script or confusable names. This is a lead, and it needs a confusable
  table we do not have yet. It does not belong in the first detector.

### 5. What this store will not see, and should not pretend to

- An unlogged certificate. The two hosts `dv-g3b-noct-emudhra.we-have-a-problem.com`
  and `dv-g3b-aaa-noct-emudhra.we-have-a-problem.com` exist to demonstrate it. A
  client that does not enforce Certificate Transparency accepts them. Our walk
  has no entry to retain.
- A weak key that never appears in a certificate we fetch. The eight intermediates
  were outside the logs from April 2025 until the disclosure.
- Whether a key was generated inside an HSM. The eMudhra keys were, and the
  transfer script undid that.
- Whether a particular laptop still trusts the key. Revocation in OneCRL, CRLSets,
  and the CA's own CRL protects the clients that fetch those lists. `curl`, `git`,
  and a Python that ships its own bundle do not, which is the incident site's
  point. Certificate Transparency records issuance. It does not record the trust
  store on a machine we do not operate.
- Intent. Twelve forged leaves and a backdated notBefore are a queue for a person.
  The page that shows them says what failed. It does not say the operator was
  attacked, and it does not say the name is absent from the log.

## What to keep, and for how long

| Pile | Expiry | What goes in it |
|---|---|---|
| Certificate bytes, no expiry | none | Subordinate CAs, self-issued CAs, code-signing certificates, watchlist names, any certificate that fails a test in families 1 to 3, any certificate whose subject public key is on the compromised-key list. |
| Key index | none | One fixed-width row per subject public key: the hash, the issuer hash, the log, the leaf index, notBefore, key type, modulus bits or curve, exponent class. This is the batch-GCD input and the "this key came back" input. |
| Unreadable logged bytes | 90 days, 10 percent, 4 GiB of the newest | An entry the reader cannot frame. This is the sample of bad bytes a log did append. A submission the log does not append is not an entry, and a walk has nothing to retain. Filling the disk with that firehose is the spam the cap is there to refuse. |
| Lookup pointer, or a sample | the window the admin page sets | Every other logged certificate. The bytes can be fetched again from the log. The key-index row cannot be reconstructed from a pointer if we never stored the key. |

A structural failure in families 1 to 3 outranks a sample and a pointer and a day limit. An unreadable entry does not: that pile is the capped recent sample above. Neither outranks an
explicit decision to drop a false positive, and that decision names a person and a
date, the same shape as clearing a freeze. The admin page has the unreadable sample.
It does not yet have a class for a structural failure. Until a detector exists, the
classes already set to "keep the certificate" are the part of that pile we can apply:
subordinates, code signing, and the watchlist.

The key index is the piece that must not follow the 90-day instinct. Shared
factors and a compromised-key list published next year both refer to keys logged
this year. Dropping the certificate bytes saves the disk. Dropping the key hash
throws away the only join key those tests have.

Size, so this stays on one disk. A key-index row on the order of 64 bytes, one per
distinct key, is a few hundred gigabytes across several billion keys, in the same
band as the packed name index. The forever-bytes pile is the CA layer plus code
signing plus watchlist hits plus anomaly hits. That is the small set. The leaf
firehose stays a pointer.

## What to build, in that order

None of this is built by this note.

1. Count distinct subjects and distinct issuers per subject public key. The hash
   is already a column. The cluster is the query.
2. The small-scalar test on P-256, P-384, and P-521. One key, no batch, and it is
   the test that would have named the eMudhra keys had those certificates been in
   a log we read.
3. RSA modulus length and public exponent, recorded on the key-index row at parse
   time so the batch job does not re-parse the certificate.
4. Serial length and serial repetition per issuer.
5. notBefore and notAfter against the issuer certificate in the CA catalog, and
   against the log entry timestamp when we have stored it.
6. A compromised-key file the admin page can edit, the same way it edits domains.
   Rows are SPKI hashes copied from a disclosure, with the URL and the date. The
   file starts empty. Hashes do not get typed in from memory.
7. Debian weak keys and ROCA, each behind its published test vectors.
8. Batch GCD over the key index, as a job, after the index exists. It is not a
   check on the way into the store.

A hit is a row in the reader: the test name, the key hash, the log, the leaf, and
the certificate. `may_claim_absent` stays false. The row does not say the name was
never issued by anyone else, and it does not say the key is the only weak key in
the log.
