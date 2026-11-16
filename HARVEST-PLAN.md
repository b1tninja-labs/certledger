# Harvesting CT: what is perishable, what is merely expensive

Written 2026-11-05, to answer a specific question: **how long are the original CT logs available**, and what
should start being collected before the answer becomes "no longer". Everything numeric below was measured the
day of writing from this machine unless stated otherwise; the arithmetic is computed by a script, not by hand,
because hand arithmetic has already produced two wrong figures on this project's roadmap (see
`ROADMAP.md` and section 10 of `PORTFOLIO.md`).

The stated goal — *every certificate issued by every globally trusted CA* — is restated honestly at the end.
Parts of it are collectable; parts of it are not collectable by CT at any price.

## What the record says about retention

**There is no retention obligation in CT.** `grep` for `retain`, `retention`, `delete` or `archive` across
RFC 6962 and RFC 9162 returns **nothing**. The only relevant normative text is RFC 9162 section 4.13, "Shutting
down a log", and it is a **SHOULD**, with four steps:

1. Make it known out-of-band that the log will be frozen.
2. Stop accepting submissions (return `shutdown`).
3. After the MMD from the last submission passes, issue a **final STH** and publish it as a log parameter; the
   log's private key may then be destroyed.
4. "**Keep the log running until the certificates in all of its entries have expired or exist in other logs.**"

That terminus is the whole answer to the question. A log's data is expected to remain reachable only until its
content is either **expired or duplicated elsewhere** — which is a reasonable rule for clients verifying SCTs,
and is *not* a rule that preserves the historical record for anyone doing later analysis. A 2013-era log whose
certificates all expired years ago is, under section 4.13, free to stop.

## What is actually reachable, measured today

`log_list.json` v3 lists **26** logs across 11 operators: **21 usable, 2 readonly, 3 retired**.

| Probe | Result |
| --- | --- |
| Logs answering `get-sth` | **23 of 26** |
| The 3 retired logs | **all unreachable** — `Let's Encrypt Oak2026h2` and both "bogus placeholder" test logs refused the connection entirely |
| Logs serving their own index 0 | **22 of 26** (the 23rd, TrustAsia HETU2027, answered `429` — rate limited) |
| `get-anchors` | **served by nobody.** RFC 9162 section 5.7 defines `GET <base>/ct/v2/get-anchors`; Cloudflare answers **403** and Google **404** on that v2 path, and every v1 path 404s. RFC 6962 section 4.7 does define the v1 equivalent, `GET <base>/ct/v1/get-roots`; whether `get-roots` was among the v1 paths probed is not recorded |

Two conclusions follow, and they point in opposite directions:

- **While a log is live, it serves its whole history.** Every answering log handed back index 0. There is no
  evidence of partial retention — a log is available or it is gone.
- **Gone means gone.** The one recently-retired real log in the list (`Oak2026h2`) is *already* unreachable. One
  sample, so not a rate — but it is the direct measurement of the window, and it is small.

Also worth naming: **there is no search-by-issuer message in the API.** RFC 9162 section 5 offers submit,
`get-sth`, consistency proof, inclusion by leaf hash, inclusion plus STH plus consistency by leaf hash (section 5.5), `get-entries`, and the trust anchors (section 5.7; v1's `get-roots`, RFC 6962 section 4.7). Combined with the
possession-not-membership property recorded in `INCIDENT-CT-FORENSICS.md`, that means the goal set can only be
built by **reading everything and filtering afterwards**. There is no shortcut query.

## The perishable artifact is not the entries — it is the signed heads

Entries are as durable as the operator's goodwill. **Signed tree heads are not recoverable retroactively at
all**: a head is a statement about the tree *at a moment*, and the moment passes. Section 4.13 step 3 exists
precisely because clients need to audit a log while it is alive; nothing lets you ask later what head a log
published in March.

So the cheapest, highest-value collection is not the 190 TB walk. It is the **STH journal**: poll every log on a
fixed interval, keep every head, and chain consecutive heads with consistency proofs.

- Cost: 23 logs x 24 heads/day x ~700 bytes = **~0.4 MB/day**. Terabytes of entries can wait; heads cannot.
- What it buys: fork detection over the whole fleet (a head that cannot be made consistent with its predecessor
  is the evidence, and `ctspy` already verifies both consistency and inclusion), a monotonic spine for every
  future completeness claim, and the ability to prove years later that a log committed to a given root at a
  given time.
- **Why it does not need the anchor decision.** Recording a signature is not accepting it. The journal stores
  *assertions with timestamps* — the whole point is to keep evidence about logs we are not relying on. The
  anchor and pin decision gates *trusting* a log's current head to publish completeness claims; it does not
  gate writing down what the log said. Monitoring is also exactly the use the log-list policy permits (the
  contractual question in `PORTFOLIO.md` section 9 item 2 is about *republishing* and about driving enforcement
  in non-Chrome clients).
- Hardening worth doing at write time: S3 Object Lock (WORM) on the journal prefix turns "we recorded this"
  into "we recorded this at T and cannot have rewritten it", which is the difference between a log file and
  evidence.

The second-cheapest perishable collection is **the beginning of every log**: index 0 outward for a bounded slice.
Early content is where uniqueness is highest (early logs held issuance nobody else saw), it is where section
4.13's "all expired" excuse bites first, and a few thousand entries per log is gigabytes, not petabytes.

## The size of the whole corpus, computed from measured inputs

Summing the `tree_size` each live log signed today, applying the page size that operator was observed to serve,
and the bytes-per-entry observed in the same responses:

| Operator | Observed entries/response | Leaves (billions) | Requests (millions) | Wire volume (TB) |
| --- | --- | --- | --- | --- |
| Google | 32 | 8.17 | 255.2 | 59.2 |
| TrustAsia | 32 | 6.63 | 207.3 | 26.7 |
| Cloudflare | 256 | 7.64 | 29.8 | 50.6 |
| Sectigo | 256 | 6.19 | 24.2 | 41.4 |
| DigiCert | 256 | 5.20 | 20.3 | 12.3 |
| **Live fleet total** | | **33.83** | **536.9** | **190.3** |

Five caveats that change what those numbers mean:

- **The universe roughly doubled the same afternoon, and the table above is now known to be half of it.** Every
  count here reads the list's `logs` array. `log_list_schema.json` requires operators to carry a second array,
  `tiled_logs` — the Static CT API — holding **109 entries**, of which the 93 that answered carry **28.67B
  production leaves** reachable today (14.05B in `usable`, 9.09B in logs with no state at all, 5.09B `rejected`),
  and four operators (Microsec, GoDaddy, HARICA, SwissSign) run **no RFC 6962 log whatsoever**. Adding it gives
  **~69B leaves**, with cross-protocol duplication unmeasured, so the spine and DER figures below are re-derivation
  candidates, not constants to scale. See `BROWSER-POLICY.md` §7.

- **The fleet total is the enforcement list's fleet, and that list is 19% short.** `log_list.json` carries 26 logs;
  Chrome's `all_logs_list.json` carries **45**, and the 19 it alone shows hold **13.63B leaves**, of which **6.52B**
  are publicly-trusted production issuance in the rejected 2026h1 generation (15 of the 19 still answer `get-sth`).
  Counting only usable+readonly gives 33.83B where the population is nearer **40.4B**. See `BROWSER-POLICY.md` §2.

- **Cloudflare's counts are witness leaves, not certificates.** Static-merge logs add a leaf per submission, so
  one certificate submitted to several logs appears repeatedly; `ctspy/docs/interop.md` records a 6.7-billion-entry
  tree holding a far smaller set of merged entries. The requests are still real even where the yield is not.
- **190 TB is JSON wire cost, not storage.** Responses are base64 (about 1.33x inflation) and `extra_data` repeats
  the same issuer chains across thousands of entries. Deduplicated by certificate, with chains stored once and
  keyed by hash, the durable footprint should be a fraction of the transfer — order 30-40 TB, to be measured on
  the first real slice rather than promised now.
- **429 is the binding constraint, not capacity.** One modest probe was rate-limited. Sized on bandwidth alone,
  this becomes a crawler that gets itself blocked and then reports its holes as absence.

The number to hold onto: **537 million requests**, of which 462 million belong to Google and TrustAsia serving
32 at a time. Assuming everybody caps at 32 predicts 1,057 million — twice the real figure, and the entire
difference is one measurement per operator.

**Corrected the same day, in the direction of "this is not a constant."** `ctspy/tools/page_caps.py` asked all 23
usable logs for 16, 64, 256 and 1024 entries from one offset and recorded what came back. Entries per response
ranged from **1 to 250**, and the spread *within* an operator exceeded the spread *between* them: Google served 6,
22, 30 and 32 across its four logs; DigiCert served 1 on one log and 222 on another; the same log asked again ten
minutes later returned 6 where it had returned 8. What held steady was the **response size per entry — 4,528 to
8,200 bytes, median about 6.5 KB** — because `extra_data` carries the issuer chain. The ceiling is therefore on
bytes, entries-per-response describes that day's entries as much as the operator's configuration, and 537M is one
sample of a moving quantity: the same arithmetic on the later sustained pages gives **~1.6B requests**.

The estimate that survived is the one that does not depend on page size at all: **~207 TB of JSON responses** at
the measured bytes per entry, against 190 TB from the earlier route. Two measurements 9% apart, on a quantity that
is stable precisely because it is counted in bytes. So size the walk in bytes and in the request rate operators
tolerate, and treat the request count as the thing they ration rather than a capacity to plan against — TrustAsia
answered `429` on two of its four probe steps at four-way concurrency.

### Two logs have stopped issuing — and the list says `readonly`, which I first misread as `usable`

Asking every listed log for the timestamp of its own newest leaf — the fleet's present defined by the logs rather
than by a clock — gives a **median head age of 0.0012 days and a spread of 414 days**, because two Sectigo logs
have stopped:

| Log | Newest leaf | Age | Tree size | List state | List seal |
| --- | --- | --- | --- | --- | --- |
| Sectigo Mammoth2026h2 | 2025-09-18T15:34Z | **414.31 days** | 57,634,084 | `readonly` | 57,634,084 ✓ matches |
| Sectigo Sabre2026h2 | 2025-11-11T05:01Z | **360.75 days** | 68,732,793 | `readonly` | 68,732,791 — **serves 2 more** |

Every other log's newest leaf was within 40 minutes of the probe; 22 of 23 answered at all. Three consequences.
**The live fleet is 20 logs, not 23** — "answers `get-sth`" measures availability, not issuance, and the walk
budget should follow the logs that are actually issuing. **These two need one finite pass and no watching**: their
trees are fixed at 126M leaves between them, about 2% of the Sectigo row in the table above, so they are cheap to
close out entirely. And **key on `tree_size`, never on the STH timestamp**: both frozen logs were signing fresh
heads an hour before the probe, so a staleness alarm built on head timestamps would have called them healthy.

This section originally described both logs as listed `usable`. That was wrong, and the correction matters more
than the error: `BROWSER-POLICY.md` §5 shows the list carries a `final_tree_head` per closed log, and my
`usable_logs()` helper deliberately folds `readonly` into the fleet for interop sweeps, which is fine for asking
"does the fleet answer" and misleading for asking "what does the list claim". Checking the seal against the served
tree is what turned a misread into two findings — Mammoth matches its seal exactly, and Sabre serves **two entries
beyond** a seal the list stamped 54 days before those entries were created.

### What period each log can witness

`tools/duplication_probe.py --era` asks each log for the timestamp of its first and its newest leaf — two requests
per log, and the only honest way to state what a log covers, since `get-entries` is indexed and never timed.
Measured at list v96.2, live logs abbreviated:

| Log | State | Tree | First leaf | Newest leaf |
| --- | --- | --- | --- | --- |
| DigiCert Wyvern2026h1 | `rejected` | 1.22B | 2024-07-02T01:49:08Z | **2026-06-30T23:59:58Z** |
| DigiCert Sphinx2026h1 | `rejected` | 1.10B | 2024-07-18T18:39:30Z | **2026-06-30T23:59:58Z** |
| Sectigo Sabre2026h1 | `rejected` | 88.7M | 2024-06-26T11:44:54Z | 2025-11-11T08:06:10Z |
| Sectigo Mammoth2026h1 | `rejected` | 65.2M | 2024-06-26T11:44:42Z | 2025-09-18T15:17:27Z |
| Sectigo Mammoth2026h2 | `readonly` | 57.6M | 2024-06-26T11:46:31Z | 2025-09-18T15:34:02Z |
| Sectigo Sabre2026h2 | `readonly` | 68.7M | 2024-06-26T11:46:37Z | 2025-11-11T05:01:07Z |
| DigiCert Wyvern2026h2 | `usable` | 2.21B | 2024-07-18T18:39:30Z | live |
| DigiCert Wyvern2027h1 | `usable` | 434.8M | 2025-09-10T10:41:55Z | live |
| Google Argon2026h2 | `usable` | 3.49B | 2024-06-13T10:43:47Z | live |
| Google Argon2027h1 | `usable` | 901.6M | 2025-07-31T18:09:26Z | live |
| TrustAsia log2026a | `usable` | 3.02B | 2024-04-30T07:49:47Z | live |

Three things this says that no field of the list does:

- **`rejected` is not always withdrawal for cause.** Both DigiCert logs stop at *exactly*
  2026-06-30T23:59:58Z — a handover on the half-year boundary, visible in the trees and not in prose. That answers
  a question `BROWSER-POLICY.md` §5 had left open pending the lifecycle explainer, at least for this generation.
- **A `readonly` timestamp is when Chrome recorded a state, not when issuance stopped.** Mammoth2026h1's last leaf
  (15:17:27) sits two hours *before* the 17:20:00Z stamp carried by its sealed sibling, and Sabre2026h1 kept
  issuing until 2025-11-11T08:06:10Z while Sabre2026h2's own last two entries are stamped 02:23 and 05:01 that
  same morning. The list's clock and the log's clock are different instruments.
- **The rejected generation's era is not orphaned.** `Wyvern2027h1` (from 2025-09-10) and `Argon2027h1` (from
  2025-07-31) both cover the DigiCert logs' final months, so a live witness exists in time. Whether it holds the
  *same certificates* is a content question, and it is the one that decides whether the extra 6.5B leaves enlarge
  the archive or merely restate it.

One more observation, labelled as weak: first-leaf timestamps repeat across logs — `Sphinx2026h1` and
`Wyvern2026h2` share 2024-07-18T18:39:30Z exactly, and all four Sectigo logs begin within 115 seconds of each other
on 2024-06-26. Identical first leaves suggest a shared submission stream at inception, but one instant is not a
fan-out measurement, and the pairs below are what a fan-out measurement looks like.

## Deployment shape: Fargate in production, the same image locally

The constraint is that a harvest task must be **restartable, idempotent, and provably what it claims**. That
yields a small, boring architecture.

**Local (Docker Compose).** Three services: `harvest` (the Python fetcher — the *same image* Fargate runs),
`minio` (S3 API, so storage code never grows an "if local" branch), and `schedule` (a timer standing in for
EventBridge). One bind-mounted volume for segments. No database, no queue, no framework. If local cannot reach
the same code path as the task, local is a lie.

**Production (Fargate).**

| Piece | Shape |
| --- | --- |
| Harvest task | Stateless, one `(log, start, end)` range per task, taken from a ledger of work. Ephemeral storage is capped near 10 GB, so segments are **streamed to S3 with multipart uploads and never accumulated**. Spot capacity: a reclaimed task loses one range and re-runs it. |
| Work ledger | Ranges with per-range state. This is `GapState` in disguise and should be the *same* representation, so the crawler's bookkeeping and the completeness claims are one thing that cannot drift apart. |
| STH journal | Separate task, 15-60 min schedule, S3 prefix under Object Lock. Runs forever, whatever the budget says. |
| Verifier task | Separate role with no write access to raw. Re-verifies sampled slices against journalled heads using `ctspy`, in-tree, per I10 (verification is not pluggable). |
| Rate handling | Per-operator concurrency ceiling, exponential backoff honouring `Retry-After`, and a distinct ledger state for "refused because we asked too hard", so throttling never becomes an unrecorded hole. |
| Identity | A `User-Agent` with contact details. Crawling a public good anonymously and at scale is how the ecosystem gets nice things withdrawn. |

**Segment layout.** `s3://<bucket>/<log-key-id>/<start:012d>-<end:012d>.jsonl.gz` plus a sibling `.meta.json`
holding the requested range, entries actually returned, SHA-256 of the raw response, `retrieved_at`, the log's
head at fetch time, and the task identity. That is the provenance contract `trustatlas/PLAN.md` already
specifies — one contract, both consumers, and an artifact whose recorded command must reproduce its bytes.

**Cost** is stated here in TB-months on purpose: ~190 TB transferred, order 30-40 TB resident. Pricing must be
checked at purchase rather than quoted from this document. Inbound transfer is free and requests are not the
expensive part, so the decision turns on the resident storage class and on how much raw text is worth keeping.

## Sizes, tiers, and the query path (measured 2026-11-05)

Measured over 125 real DER blobs (certifi's bundle plus this workspace's fixtures — mean **1,050 bytes** each) with
zstd, because the intuitive answer — certificates are text-ish, they will compress — is wrong, and the wrongness is
load bearing.

| Measured | Result |
| --- | --- |
| signature + SPKI as a share of a certificate | **median 62%** (range 28%-79%) |
| zstd-19, one frame per certificate | **1.14×** |
| zstd-19, all certificates as a single stream | **1.40×** |
| zstd-19, per certificate with a trained 16 KB dictionary | **1.50×** |
| zstd-12 on a column of SHA-256 digests | 64,000,000 → **64,001,477** |
| spine `leaf_hash` column | **32.00 B/leaf**, irreducible |
| spine `issuer_key_hash`, **sorted** | **0.003 B/leaf** |
| spine `issuer_key_hash`, unsorted | **2.047 B/leaf** |
| spine timestamp + leaf_index deltas | ~**0.000 B/leaf** |

*How these were measured:* inputs were certifi's `cacert.pem` (120 blocks) plus this workspace's five DER
fixtures; `zstd` at level 19 for the certificate rows and level 12 for the megabyte-scale columns; the spine
columns from 2,000,000 synthetic rows, seed 20261105, 300 distinct issuer keys in 100,000-row runs, leaf hashes from
`random.randbytes` so the column is genuinely incompressible. A CRL and a defect fixture are excluded from the
signature-share statistic (124 of 125 parsed): the CRL fixture is the single blob `parse_certificate` refuses, and
that is the decoder working, not a gap in the measurement.

**Certificates are deduplicable, not compressible.** A median 62% of every certificate is a signature and a public
key — random bytes by construction — so the ceiling on *distinct* certificates is about 1.5×, and per-record
compression is the worst case at 1.14×. The savings are in layout and in not storing the same thing twice:
**sorting the issuer-key column is worth 680×, which is more than any compressor will ever return.**

**The thing that answers queries is about a terabyte.** At 33.83B leaves the spine — leaf hash, log, leaf index,
timestamp, issuer key — is **1.08 TB**. Full DER for every leaf is **35.5 TB** before deduplication, which lands on
this document's "order 30-40 TB resident" from an independent direction. The 190 TB figure stays wire cost.

**Provability and interpretability are different tiers, and only one of them may be sampled.** RFC 9162 §2.1.2 gives
the algorithm for checking a list of entries against a signed tree head, and it opens by naming the precondition:
"When a client has a complete list of entries from 0 up to tree_size - 1". It also needs only
`HASH(0x00 || entries[i])` per entry — the **leaf hashes**, not the certificates. (RFC 6962 §2.1 defines the same
construction for the v1 logs still in service, `MTH(D_n) = HASH(0x01 || MTH(D[0:k]) || MTH(D[k:n]))`; 6962 is itself
obsolete, superseded by 9162, so the successor is what to cite.) That makes the ~1.1 TB hash spine the artifact that
buys coverage claims, and it is cheap enough to keep complete and hot forever. The DER is what lets anyone say
something about a certificate's *content*, and selectiveness there is a policy decision that must be recorded in the
artifact's coverage metadata: a store that kept every tenth certificate can answer questions about what it kept and
nothing else. So **age-tier whole closed windows, never sample inside one** — a partial leaf-hash set cannot
recompute a root, and the window's claim would die silently rather than fail loudly.

### Tiers, with the rules that actually bind

Read off AWS's own storage-class table rather than from memory — which matters, because the "140 KB minimum billable
object size for Deep Archive" figure in circulation is not what the current table says:

| Class | Minimum duration | Per-object overhead | First byte |
| --- | --- | --- | --- |
| Glacier Deep Archive | **180 days** | **+40 KB metadata** (32 KB at DA rate, 8 KB at Standard) | hours |
| Glacier Flexible Retrieval | **90 days** | **+40 KB metadata** | minutes to hours |
| Glacier Instant Retrieval | 90 days | **128 KB minimum billable object size** | milliseconds |
| Intelligent-Tiering | — | objects **under 128 KB never auto-tier** (always Frequent rates) plus a per-object monitoring charge | tier-dependent |

The binding constraint is therefore **object count, not gigabytes**, and it bites twice. Writing 33.83B one-object-
per-leaf entries would cost roughly **$152,000 in write operations alone** at R2's published $4.50 per million, and
40 KB of archive metadata on a 1 MB object is 4% of the object. At 1-4 GB per object both effects vanish
(0.001%-0.004%), which turns the `<start>-<end>` segment layout above from a style choice into a requirement: a
segment that happens to be one page is a disaster. The pack is also the **restore unit**, because the archive
classes restore whole objects — so 1-4 GB is the granularity at which an audit reads, and the offset index carried
in the spine is what lets a single record be pulled with an HTTP range request and nothing restored at all.

**Lifecycle rules beat Intelligent-Tiering here**, precisely because the access pattern is known: harvest data is
written once, read perhaps, never read again on schedule. IT exists for unknown patterns and charges per object to
discover what we already decided.

**Egress, not storage, is what a public artifact pays.** R2 publishes **free egress** at $0.015/GB-month Standard
($0.01 IA, plus $0.01/GB retrieval, 30-day minimum duration); AWS charges egress per GB and its numbers render
dynamically, so they belong in a purchase decision rather than in this document — the same reason the figures here
are TB-months. That produces a design bar rather than a vendor choice: **a dataset nobody can mirror is not an
artifact.** A 1.1 TB spine is mirrorable by one person over a home connection in hours; a 35.5 TB DER tier by an
institution; a 190 TB JSON archive by nobody, which makes it private in practice whatever the licence claims.

### Where Athena fits, and where squashfs does not

Athena bills **$5.00 per TB scanned**, and its own pricing example confirms that partitioning, compression and
columnar layout all reduce what is billed. Worked against the sizes above: a full spine scan is **$5.40**, a
log-and-month slice is around **$0.01**, the whole DER tier is **$178**, and the raw 190 TB JSON would be **$950**
per query. That makes Athena the right tool for *counting the world* — a scheduled audit re-deriving coverage
numbers for a few dollars a month — and the wrong tool for the hot question. "Is fingerprint F in log L, and what
did CA X issue in March" is a key-to-posting-list lookup, and a scan engine holds no index for it. So the answer
path stays sorted columnar segments plus a sparse offset index served by range requests, and both consumers read the
**same files** — which is what keeps the artifact shippable instead of becoming a database somebody has to operate.

**squashfs is the wrong tool for the store and a good tool for the bundle.** Its image must be built whole: there is
no cheap append, so a 33-billion-record growing dataset means rebuilding images, and its compression runs per block
over what are, for us, small records — the 1.14× case measured above rather than the columnar one. Where it belongs
is shipping a bounded, read-only corpus: a per-snapshot trust-anchor bundle, a conformance corpus, Android's
one-PEM-per-file directory — one file, one checksum, mountable and greppable instead of 500,000 small files to
unpack. Same reasoning as the pack above, opposite conclusion, because the access pattern differs.

### The static (tiled) tier: what a tile costs, and what operators publish (measured 2026-11-06)

Everything above prices the harvest in RFC 6962 `get-entries` bytes, because that was the only read path measured.
The `tiled_logs` array is read differently — a `checkpoint`, then `tile/data/<N>` — and both the byte cost and the
reachability turn out to be unlike the submission path. `ctspy/tools/tile_probe.py` takes these numbers.

- **A data tile holds 256 entries and costs 1,251.23 bytes per entry.** Tile 999 of Google ParcelYard2026h2: 320,315
  octets, 256 entries, 256 distinct keys, 512 issuer fingerprints, all `x509`, our own gzip-9 1.92×. Against the
  4.5–8.2 KB per entry measured for `get-entries`, the static tier carries an entry in **roughly a fifth to a
  seventh of the bytes** — a `TileLeaf` stores no SCT signature and replaces the chain with 32-byte SHA-256
  fingerprints, keeping only the certificate (or TBSCertificate) itself.
- **So the DER tier does not double again.** Tiled logs are a cheaper transcript of the same content, not a second
  copy of it at equal cost. The 5× is one tile of one operator's log, not a fleet constant.
- **Format, from the bytes rather than the prose:** a data tile is a *bare sequence* of `TileLeaf` — no TranscriptItem
  framing, no per-entry length. The first byte of a real tile is `0x00`, the high byte of a uint64 timestamp, where a
  Comet-framed item would begin `0x06`.
- **What operators publish is the decision-grade finding.** ParcelYard2026h2 serves tiles **100 through 999 only**:
  indices 0, 1, 10, 1000 and 6,419,231 all answer 404 through the published host, while the same log's checkpoint
  claims **1,643,345,996** entries. About **0.016%** of that tree is published as tiles. Let's Encrypt Willow2026h2
  serves its checkpoint (1,026,703,383 entries, four signatures) and answers **403 for every tile**, with or without a
  `Range` header. Neither of the two operators tried can be harvested from the beginning over the static read path —
  one publishes a slice, the other refuses — so a tiled-log leaf count is a statement about the *tree*, not about what
  a monitor can fetch.
- **A 200 is not a tile.** `https://<bucket>.prod.certificate.transparency.goog/tile/data/<N>` returns **200 with
  `text/html`, 39,531 bytes of Google boilerplate, for every path** — including indices that cannot exist. The
  `https://storage.googleapis.com/<bucket>` form Chrome publishes in `monitoring_url` answers a real GCS XML 404.
  Any harvester that trusts status codes alone will compress a marketing page into its transcript: require
  `application/octet-stream`, and treat a 200 without it as absent.
- **Still unmeasured here:** the frontier for the other 61 tiled logs (is Google's window retention or a partial
  mirror?); cross-protocol duplication between a tile and an RFC 6962 window at the same instant, which needs the
  timestamp-window seek that is no longer in the tree; and the partial-tail form `tile/data/<N>.p/<W>`, which is what
  a monitor must fetch to verify the newest entries.

### Still unmeasured, in the order it would be worth measuring

- **Log-to-log duplication: first numbers, and they are not one number.** `ctspy/tools/duplication_probe.py`
  sampled the tail of six logs (1,024 entries each) and joined on the entry's own bytes, not the leaf hash — which
  differs per log by construction (RFC 6962 section 3.4 puts the log's timestamp in the leaf). **Within a log: no
  repeats at all** — 1,024 distinct entries out of 1,024 in each of the six, so static-merge redundancy is not what
  the DER tier is paying for in these windows. **Between logs it depends entirely on the CA**: Sectigo's
  Mammoth2026h2 and Sabre2026h2 shared **31.7% of entries** in their common interval (325 of 1,024; 1,963 leaves
  collapsing to 1,638 distinct, a **1.2×** deduplication), while DigiCert's two Wyvern logs shared **zero**, as did
  DigiCert against Google Argon2027h1 (**1.0×**). That is consistent with a browser policy requiring two SCTs from
  two *operators* — two logs of one operator buys nothing, so DigiCert does not duplicate across its own pair while
  Sectigo does anyway. Two honest limits: the windows are seconds wide, and pairs whose spans failed to overlap
  reported `no common interval`, which is an artifact of sampling logs sequentially rather than a fact about them.
  So the DER tier's deduplication factor is **operator-specific and currently bounded near 1.0×–1.2×**, not a fleet
  constant. Settling it needs the concurrent (or timestamp-seeked) version of the probe, and Cloudflare's Nimbus
  logs, which were not among the six and are where static-merge would show up if it shows up at all. The byte-level
  versus key-level trap still stands: 29 anchors are shared between certifi and this machine's store *by key* while
  all 125 fingerprints differ.

  A second run, this time fetching the logs **concurrently**, reproduced the two findings that matter and killed the
  method. Sectigo's pair shared **29.3%** (was 31.7%) — so same-operator fan-out is real and repeatable — while
  Google's own Argon2026h2 and Argon2027h1 shared **zero** across 164 and 208 entries in a common window, exactly as
  the two-SCTs-from-two-operators policy predicts. **Every cross-operator pair still came back `no common
  interval`**, and the reason is now visible rather than mysterious: the logs' growth rates span five orders of
  magnitude, so a tail of 512 leaves covers 2.7 s in DigiCert Wyvern2027h1 and 1,055 s in Sectigo Mammoth2026h2, and
  whichever log finished its pages last has its window entirely outside the other's. Comparing logs therefore needs
  every log seeked to **one agreed timestamp**, not to its own head — the tail method cannot be repaired by
  concurrency alone. Measured rates from the same run, which the walk budget needs independently of that: about
  190 leaves/s (DigiCert Wyvern2027h1), 43-48 (the two Google Argon logs), 27 (DigiCert Wyvern2026h2), 22
  (TrustAsia log2026b), 0.49 (Sectigo Mammoth2026h2) and near zero (Sectigo Sabre2026h2, whose last 512 leaves span
  53 days — a standby, not a log to walk). TrustAsia refused **both** of its logs at four-way concurrency after
  four attempts each, which the tool now records as a hole rather than grinding against; that ceiling, not
  bandwidth, is what the harvest schedule has to respect.

  **A third run seeked each log to one agreed instant, and it worked** — binary-searching `get-entries` for the
  index of a timestamp, anchored on the **median log head** rather than the host clock or the oldest head (both of
  which put the window in the wrong place: the oldest-head version landed in September 2025 because of the stale
  Sectigo logs above). Measured on the same cross-operator pair twice: **DigiCert Wyvern2026h2 shared 50.9% of its
  window with Google Argon2026h2** (302 of 593) in the present, against **77.7%** in a September 2025 window. So
  cross-operator fan-out is real, large, and **variable** — call it half to three-quarters — while same-operator
  pairs sit near zero (DigiCert's own pair and Google's own pair both shared nothing) except Sectigo's, at ~30%.
  Two things must not be read off this run. The aggregate "fleet factor" printed **1.06×**, which is meaningless:
  it was computed over a 3.459 s interval that four logs happened to share, and it averaged in the near-zero
  same-operator pairs that dilute exactly the signal being looked for. And **both Cloudflare logs returned NO
  DATA** — not because the seek failed but because their leaf timestamps trail the present by about 50 minutes, so
  a window centred on "now" quietly drops the static-merge logs, which are the one place intra-log duplication
  would still turn up. Anything that wants Cloudflare in the comparison needs a window measured in each log's own
  recent issuance, not in wall-clock seconds.

  What the numbers do support is the sizing decision. Intra-log duplication is **zero in every log that returned
  data across all four runs** — 21 log samples from tails and seeked windows alike — so a log's leaves are distinct
  entries; cross-operator duplication runs **half to three-quarters**, so
  the fleet's 33.83B leaves are on the order of **17-21B distinct certificates** rather than 33.83B, and the DER
  tier is **~18-22 TB rather than 35.5 TB**. That is the only large saving available in the blob tier, it comes
  from deduplication rather than compression, and it is bounded above by the logs never sampled here.
  **This estimate now needs re-running over the enlarged universe** — the ~40.4B leaves of `BROWSER-POLICY.md` §2
  rather than 33.83B. Whether it moves is an inference, not a measurement: the rejected 2026h1 leaves come from the
  same issuers adjacent in time, so they should dedup *better* than the fleet average, which is why the dedup factor
  stays an output of the harvest rather than an input to sizing.

**Cross-generation duplication, measured the same afternoon** (`--at` mode). The enlarged universe only matters if
the `rejected` logs hold certificates nobody else holds. One 60-second window on 2026-06-01, with both sides of
every comparison covering the whole interval they share:

| Comparison | Sampled | Shared | Reading |
| --- | --- | --- | --- |
| `Sphinx2026h1` × `Wyvern2026h1` — both `rejected`, one operator | 352 / 346 | **321 = 91.19%** | one copy, kept twice |
| `Wyvern2026h1` × `Wyvern2026h2` — `rejected` × live, one operator | 69 / 1,484 | **0** | ≤ 4.3% at 95% |
| `Wyvern2026h1` × `Argon2026h2` — `rejected` × live, other operator | 1,096 / 69 | **0** | ≤ 4.3% at 95% |
| `Wyvern2026h2` × `Argon2026h2` — live × live, the control | 784 / 1,074 | **267 = 34.06%** | the detector fires |

1. **The rejected leaves are not rejected certificates.** The DigiCert pair is ~91% self-duplicate, so its 2.32B
   leaves are roughly **1.2B distinct certificates** (Sectigo's two `rejected` logs add ~0.15B leaves and probably
   much the same story, untested). Enlarging the universe by 19% grows the spine by close to that and the DER tier
   by a good deal less — which is the sizing answer, and it is a measurement rather than the earlier guess that
   duplication would absorb the difference.
2. **Those certificates are nowhere else.** Zero shared entries with the same operator's live sibling *and* zero
   with a live Google log says the `rejected` pair is the surviving record of that era. The logs where the
   operator-distinct SCTs of that era would sit — `Google Argon2026h1`, `Xenon2026h1` — are already `404`. Chrome's
   two-operator rule is what produced the arrangement, so the same rule that makes a certificate provable is what
   left one copy.
3. **Preservation order flips.** A `rejected` log holding unique content outranks a live log that will still be
   there next quarter, and its tree is finite and already known (1,217,972,030 and 1,100,493,968 leaves), so it is
   a bounded job rather than an open watch. Step 2 of the sequence should take these two first. The tiled fleet has
   the same shape and is bigger: IPng's `rejected` Gouda2026h1 and Halloumi2026h1 were serving **1.55B and 1.47B
   leaves** when measured, and Google's state-less `CoachAndHorses2026h2` carries **4.67B** — logs no list claims
   any obligation about, and which a `logs`-only harvest would never have noticed.

What is *not* published from that run is the aggregate it also prints (a fleet factor of 1.1751×). It is a
property of which logs were sampled and at what rates — the same run's pairs differ by an order of magnitude — and
reporting it as a constant would repeat the mistake this tool has already made once with a "fleet factor". The
capture lives in `tests/fixtures/duplication-cross-generation.json` with `tests/test_duplication_capture.py`
asserting the four facts, because the logs it measured can be deleted and the claim should not have to be re-made
to survive.

**Reproduced at a second instant, and the two outcomes there are both worth having.** The same logs on
2026-04-15 over a 20-second window: `Wyvern2026h1` × `Wyvern2026h2` shared **nothing** again, bounded at
**≤ 8.6% at 95%** (n = 35) — a weaker bound from a thinner sample, stated as one. The `× Argon2026h2` pair
**declined to answer**, and correctly: Google served pages of at most 30 entries in that run, the
120-request-per-log ceiling fired after 121 requests, the sample spanned 2.5 s, and the rejected log contributed 2
entries to the common interval — under the census floor, so the tool printed `sample too small` rather than dress
up a zero. Live-to-live in the same window shared **13.33%**, against 34.06% in June and 50.9% in the 2025 window:
**cross-operator overlap runs from 13% to 51% depending on which logs and which minute**, which settles it — the
harvest reports the pair and the window beside every figure, never a fleet factor. Both captures are pinned as
fixtures under `ctspy/tests/fixtures/`, with the zero, the refusal, and the non-constancy each asserted offline.
- **Whether the spine answers the first claims.** If the question is "did CA X issue this", 1.1 TB is enough and the
  DER tier may start selective; if it is "what does this certificate say", the tier order flips. Cheaper to decide
  now than after 40 TB exists.
- **The polite rate that is actually tolerated per operator**, which is a wall-clock constraint on 537M requests and
  has nothing to do with storage. It stays the reason the STH journal goes first.

## Sequenced, so that "start gathering" can mean today

1. **Log-list journal: built. Heads journal: still to do.** `ctspy/tools/log_list_journal.py` snapshots
   `log_list.json`, `all_logs_list.json`, both 512-octet signatures and the published key into a date-stamped
   directory, verifies each list as it lands and re-verifies the whole tree offline on demand — **173,779 octets a
   day**, measured, which is the ~170 KB this section estimated. It refuses to rewrite an existing day (append-only
   by construction), writes binary because the signature covers the exact bytes, and takes
   `--expect-key-sha256` for the out-of-band pin; without it the manifest says `pinned: false` rather than claiming
   authenticity it cannot have. Tamper-tested three ways: a flipped byte is caught by the recorded digest, a
   flipped byte *plus* a rewritten manifest is caught by the signature, and a substituted key is caught only by the
   pin (`BROWSER-POLICY.md` §3). Monitoring-only, which is the use the log-list Acceptable Use Policy names
   explicitly ("CT monitors and auditors"). What still needs a human: where the snapshots live, how often, and
   **where the key pin is stored** — that last one is the anchor/pin decision gating the fetch layer too.
   Then the head journal, keyed on **`tree_size` rather than head timestamp**, because closed logs keep signing
   fresh heads over dead trees (`BROWSER-POLICY.md` §5) and `log_states.md` tells monitors to keep watching
   `ReadOnly` logs until they become `Retired` or `Rejected`. **Both kinds of log need headling**: the `logs`
   array via `ct/v1/get-sth`, and the 109 `tiled_logs` via `GET <monitoring prefix>/checkpoint`, whose format puts
   origin, tree size and root hash on separate lines and may carry a `grease.invalid` provenance line to be
   ignored. Every day either journal is off is a set of heads *and a fleet membership* nobody can recover.
2. **A preservation pass over the beginnings** of the 23 answering logs: a bounded slice each, gigabytes. Take
   `DigiCert Sphinx2026h1` and `Wyvern2026h1` **first** — `rejected`, holding ~1.2B certificates measured to exist
   nowhere else, with trees whose size is already known (1.10B and 1.22B leaves). A log Chrome has marked
   `rejected` is a deletion candidate, and its sibling generation is already `404`.
3. **The page-size survey done properly** — several observations per log rather than one per operator — so the
   sizing rests on measurement instead of five samples. **Done 2026-11-05** (`ctspy/tools/page_caps.py`, all 23
   usable logs, four ask sizes each), and it broke the assumption above rather than confirming it: entries per
   response ranged 1 to 250 and moved between two runs of the same log, while bytes per entry held at 4.5–8.2 KB.
   The survey's value was to replace the request-count estimate with a byte-count estimate, not to refine the
   former.
4. **Enumerate the delisted logs — answered by measurement 2026-11-06, no archaeology needed.** Chrome publishes
   `all_logs_list.json` alongside the enforcement list: 45 logs vs 26, the extra 19 holding **13.63B leaves**, with
   **15 still answering `get-sth`** and 4 already gone (`Google Argon2026h1`, `Google Xenon2026h1`,
   `Let's Encrypt Oak2026h1`, `Google Solera2026h1`). Six of them are the rejected 2026h1 generation carrying
   **6.52B leaves of publicly-trusted issuance** — one year old, online today, and absent from the list every
   browser-facing tool reads. The walk must therefore take the union of `log_list.json`, `all_logs_list.json` and v2,
   record the state and list version each entry came from, and treat unreachable rejected logs as the loss budget
   they now are. Journaling both lists and both signatures daily costs tens of kilobytes and is the only way a later
   coverage claim can say what the world looked like when it was made (`BROWSER-POLICY.md` §2–§3).
5. **Then the walk**, log by log and budget by budget, publishing coverage as it goes. Two read paths, not one:
   RFC 6962's `get-entries` for the `logs` array, and the Static CT API for `tiled_logs` — checkpoint at
   `<monitoring prefix>/checkpoint`, data tiles at `tile/data/<N>[.p/<W>]` (gzip may arrive unasked, so clients
   must accept it), issuers at `issuer/<fingerprint>`. The tiled walk is the larger half of the population and
   `ctspy` already ships the pieces it needs (`SignedTreeHeadV2`, `tiles`), but nothing here has fetched a tile
   yet, so the tiled tier's compression and dedup numbers are entirely unmeasured. Note also that checkpoints
   carry `grease.invalid` signatures on production logs: a reader must ignore unknown provenance keys.

## The goal, restated against what is collectable

*Every certificate issued by every globally trusted CA* is three different objectives:

- **Every certificate logged to a live CT log** — collectable: 537M requests, tens of TB resident.
- **Every certificate issued** — not collectable. Unlogged issuance is invisible by construction, and
  `INCIDENT-CT-FORENSICS.md` shows why no query rescues that.
- **Every code-signing certificate** — not in CT at all. Two of the eight compromised eMudhra keys were
  code-signing CAs, which is exactly this hole.

"Every globally trusted CA" needs a source too, and it cannot be the logs: **`get-anchors` is served by nobody**
and RFC 6962's v1 equivalent, `get-roots` (section 4.7), returns an unsigned list just as section 5.7's does (RFC 9162 section 5.7: "This data is not signed"), so the anchor set must come from the store catalogs `trustatlas` is designed
to build. The two projects close a loop — `trustatlas` defines the scope, this collects the population, and SPKI
SHA-256 is the join between them.

## Leaf collection for weak-key screening (owner decision, 2026-11-15)

**Purpose.** Defensive research: find any CA or sub-CA that issues leaves with weak or entropy-less keys, the failure
the eMudhra incident showed (`INCIDENT-CT-FORENSICS.md`). The catalog comes first, CAs and then each CA's leaves.
Bulk download from CT is intended in principle, because the crt.sh replacement needs millions of certificates
anyway. **No bulk walk starts from this plan.** The logs, the window and the request budget of each walk are the
owner's to set before a run, so everything below is built and tested offline first.

**What "issuer-first" can and cannot mean.** There is no search-by-issuer message in the CT API (above, and RFC 9162
section 5). A log cannot be asked for one CA's leaves. So issuer-first is an order of *work and artifacts*, not of
requests:

1. **The CA layer first.** Every stored entry's `extra_data` carries the chain the submitter sent (RFC 6962 section
   3.1, RFC 9162 section 5.6). The issuers in those chains are the sub-CAs, including ones never logged as entries
   of their own. A small walk per log, or the corpora already held, yields the catalog long before the leaves do.
   Each chain edge is marked *signed* (`attribution.py` verified it over stored bytes) or *chain-asserted*
   (unsigned `extra_data`). Trust model I2: an unsigned chain proves nothing about who issued what.
2. **The catalog goes to trustatlas as an artifact**, `certledger.ca-catalog/1`, which trustatlas's `ta.ca_catalog`
   reads. trustatlas never fetches from a log.
3. **Leaves are partitioned by issuer as they are walked.** The walk is still a walk of index ranges (`walk.py`,
   `v2walk.py`). Each stored leaf lands in its issuer's corpus, keyed by the issuer SPKI the attribution proved, and
   by the chain-asserted one otherwise, labelled as such. The order lets screening of a CA begin as soon as that
   CA's leaves are present, without waiting for the whole log.

**The screener's corpus format.** The format is the handoff for emitm's `gpu_leaf_scan.py` (forwarded by ctspy to
the coordinator). Point extraction from the SPKI (curve, x, y; RSA modulus and exponent) is asn1core's
(`asn1core.keys.parse_spki` returns the curve OID and the point octets today), and certledger calls it by path.
- **Records** are fixed-width: 48 bytes of x, 48 bytes of y, curve_id, flags, then source_len and source.
- **Dedup and storage:** records are deduplicated by SPKI and point and sharded. When a key cannot be written as a
  record, the shard falls back to concatenated PEM.
- **Provenance:** each shard has a `.meta.json` with collected_at, logs[] (id and URL), segments[], curve_counts,
  total_leaves, distinct_keys, and the tool and its version. The SPKI travels beside the coordinates. CA certificates
  are flagged apart from leaves.

**Coverage is graded, never assumed.** Coverage is reported per issuer, log, window and curve. It is built on
`certledger.coverage-index/1`, so an unwalked range stays unwalked and is never "no weak keys". The screener reads
P-384 only, so curve_counts travel with every verdict: an issuer screened on its P-384 leaves has said nothing about
its P-256 or RSA ones.

**Decided with the coordinator, 2026-11-15:**
- **Issuer-first.** It orders the work and the artifacts, not the requests. RFC 9162 section 5 has no issuer query.
  The CA catalog comes first. Every walk is a full walk, partitioned by issuer key as it goes, and per-issuer corpora
  and coverage grades are what come out of it.
- **Dedup.** There is one record per distinct key. Every certificate that carried that key, precert and final, in
  every log, is listed in the shard's `.meta.json`.
- **Storage.** Shards go in a local data directory only and are never committed or published. Their retention is
  the owner's call, inside `cl.aup-review`.
- **Record layout.** The curve_id values, the flags and the shard size are **not fixed** until emitm's handoff text
  arrives verbatim. If it lacks them, they go to the owner.

**From emitm's handoff text (received verbatim via ctspy, 2026-11-15).**
- **The record.** `48 bytes x, 48 bytes y, curve_id:uint8, flags:uint8, source_len:uint16, source bytes`, one
  record per distinct key.
- **Who emits coordinates.** asn1core does, so no consumer re-parses DER: `asn1core.keys.key_material`, asn1core
  c089aa8.
- **Curve id.** It must be explicit, never inferred from the key length.
- **Shards.** They must let a scan start before the corpus is finished, "e.g. one file per log or per ~1M keys" (a
  suggestion, not a spec). Concatenated PEM is the acceptable fallback; one file per certificate is the shape to
  avoid.
- **Purpose.** The screen looks for small private exponents across the whole population.
- **Scale.** The screener's host point walk (about 58k additions/s) is the bottleneck. A corpus of tens of millions
  of distinct keys turns the scan into a real implementation project for emitm, so `distinct_keys` must be reported
  early.

**Still not specified, for the owner (the handoff says to decide them, and certledger does not guess):**
- the curve_id values;
- the flags bit layout;
- what the source bytes contain;
- how P-256's 32-byte coordinates sit in a 48-byte field;
- the shard size;
- the `.meta.json` fields, which the handoff cites from `M:\trustatlas\README.md`, outside this workspace;
- the handoff's three scope questions:
  - which curves (P-384 only today; the corpus is likely mostly P-256);
  - which window (by notBefore; a walk is by index, so the window filters the corpus, not the requests);
  - which named logs.

**Proposal (certledger's, not yet agreed with the screener):** P-521 keys (whose 66-byte coordinates exceed the
48-byte field), RSA keys and compressed EC points go to the PEM-fallback shards. Those shards' meta says so, so
the screener's coverage report cannot count them as screened.

**Findings never go in certledger.** A recovered key becomes a proof of possession in `keyproof`'s register, after
disclosure, and disclosure is the owner's call. certledger holds the corpus and its coverage. It holds no verdict
about any key.

## Unverified

- Page sizes: one observation per operator, from index 0. 32 and 256 are observed caps, not proven maxima.
- Retired-log reachability: the 3 `retired` logs in v3 are all unreachable, and 4 of the 19 logs absent from the
  enforcement list are unreachable too. Still a sample, not a rate — but the denominator is now published.
- The 30-40 TB deduplicated figure: untested. Measuring it is the first job of the preservation pass.
- ~~Whether delisted-but-still-serving logs exist.~~ Answered: **15 of 19 still serve**, holding 13.63B leaves
  between them (`BROWSER-POLICY.md` §2). Whether the rejected logs' certificates are already wholly present in other
  operators' logs is not answered, and the 51-78% cross-operator overlap says the answer is "mostly, not entirely".
