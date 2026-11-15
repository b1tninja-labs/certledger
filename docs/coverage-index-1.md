# `certledger.coverage-index/1`: per log, what was inspected under which signed head

This is the artifact `certledger/coverage.py` writes and trustatlas's `ta.consume_index` reads instead of
certledger's store. For each pinned log it names one accepted signed tree head and partitions every position
under that head into ranges the store *holds* and ranges it has *not walked*, each unwalked range with the
reason it was not read. It says whether the held leaves are the whole signed tree, and whether an absence claim
is supportable. It does not list certificates; that is `certledger.host-evidence/2`'s job. This file gives the
shape a consumer can rely on. `coverage.validate` is that shape in code, and `tests/test_coverage_index.py` pins
every refusal it makes. When this file and `validate` disagree, `validate` is right and this file is the bug.

## Status of the contract

- **Built to the standard, over an empty store.** ROADMAP row `cl.coverage-index` gates the artifact on
  `cl.fetch`, because the store fills only through a fetch layer that waits on the anchor and key-pin decision.
  The owner has since asked for work built to the standard rather than to current limitations, so this is the
  contract and the code, exercised on synthetic logs, exactly as `cl.host-evidence` was ("contract only"). Over
  today's real store every pinned log reads `no-head` or `unwalked`.
- **Not yet ratified.** See "What the owner must ratify" below. Until then a consumer may build against the
  shape, but nothing should be published under the name.
- **Changes.** Adding, removing or renaming a field, a state or a reason class makes a new schema, `/2`. A
  consumer that reads `/1` should refuse a document whose `schema` it does not know.

## What "inspected" means

RFC 9162 section 8.2 paragraph 2: a monitor "MUST at least inspect every new entry in every log it watches".
Paragraph 4 gives the procedure for the existing entries: fetch the STH, verify its signature, fetch all the
entries in the tree corresponding to it (section 5.6), and confirm that the tree made from the fetched entries
has the STH's hash (RFC9162§8.2¶4, steps 1-5). `get-entries` output is unsigned and is verified only by
constructing the Merkle Tree Hash (RFC9162§5.6¶3, ¶11). So a log is `complete` here only when the stored leaves'
tree hash equals the signed root, which is `WalkReport.complete` and `EntryStore.root_hash`. A count of entries
is never completeness: a store can hold the right number of leaves of another tree, and the test
`test_completeness_is_the_root_hash_never_a_count` holds one.

Section 5.6 paragraphs 7 to 9 let a log answer with a capped page, a partial range, or an empty array under
skew. None of those is the end of the tree, so a range the store does not hold is *unwalked*: unread, never
absent. RFC 9162 was checked for errata through primarysource on 2026-11-14: one is held for document update
(eid 8670, section 2.1.3.2, editorial), none is verified, and none touches sections 5.6 or 8.2.

## Document

| Key | Type | Meaning |
|---|---|---|
| `schema` | string | exactly `certledger.coverage-index/1` |
| `limits` | non-empty list of non-empty strings | what the index does not cover, stated as text a reader sees (below) |
| `logs` | list of log rows | one per pinned log, sorted by `log_id` then `origin` when `coverage.document` writes them |

Any other key is refused. Two rows with the same `log_id` are refused too.

The `limits` this producer writes appear verbatim in the example: unlogged issuance is invisible to CT by
construction, so the index never covers "all certificates" (trust model section 9, invariant 8); only the
listed logs are described; an unwalked range is unread, not empty; complete means a root-hash match, never a
count; absence needs a complete walk on two independent path classes; and coverage is stated under each row's
head, not under whatever the log has signed since.

## Log row

| Key | Type | Meaning |
|---|---|---|
| `log_id` | 64 lowercase hex | the v1 log ID (SHA-256 of the pinned key's DER SPKI) |
| `origin` | non-empty string | the pinned base URL, without a trailing slash |
| `head` | object or `null` | the accepted head coverage is stated under; `null` when no head has been accepted |
| `held` | list of `[start, end]` | half-open ranges of positions the store holds, sorted, each `0 <= start < end` |
| `unwalked` | list of range objects | every position under the head that is not held, with its reason |
| `held_root_hash` | 64 lowercase hex or `null` | the Merkle Tree Hash of every leaf held for this log; `null` when the held positions are not a contiguous run from 0 |
| `conflicted` | boolean | the recorded walk saw a position re-served with different bytes (the state table's `DIVERGENT` case) |
| `complete` | boolean | derived: there is a head, no conflict, `held` is `[[0, tree_size]]`, `unwalked` is empty, and `held_root_hash` equals `head.root_hash` |
| `absence_basis` | `{"independent_path_classes": int >= 0}` | how many independent path classes each completed a walk under this head. One recorded walk counts one |
| `may_claim_absent` | boolean | derived: `complete` and `independent_path_classes >= 2` (trust model I5) |
| `state` | one of the four below | derived from `head`, `held` and `complete` |

`validate` recomputes `complete`, `may_claim_absent` and `state` and refuses a row that disagrees, in either
direction for `complete` and `state`. A `may_claim_absent` of `false` is always accepted, because declining to
claim absence is never wrong.

**Coverage is exact.** With a head, `held` and `unwalked` together, sorted by start, must tile `[0, tree_size)`
exactly: no overlap, no hole, nothing past the head. Without a head both are empty. A tree of size 0 has no
ranges and is never `complete`, as in `walk.py`, where an empty store has no root to compare.

| State | Meaning |
|---|---|
| `no-head` | no head has been accepted for this pinned log, so its size is unknown and nothing is stated |
| `unwalked` | a head is accepted and the store holds none of its positions |
| `partial` | some positions are held, but the held leaves are not the signed tree (a gap, a conflict, or leaves of another tree) |
| `complete` | the held leaves' tree hash is the signed root |

## Head

| Key | Type | Meaning |
|---|---|---|
| `tree_size` | integer >= 0 | the signed tree size |
| `root_hash` | 64 lowercase hex | the signed Merkle Tree Hash |
| `timestamp` | integer >= 0 | the STH timestamp, milliseconds since the epoch, as signed |
| `bootstrap` | boolean | the first head accepted for this log, so nothing proved it consistent with an earlier one (`heads.py`) |
| `final_sth` | boolean or `null` | whether this head is the log's verified Final STH (RFC 9162 section 4.13 paragraph 2, `frozen.py`): `true` when it is, `false` when the log is recorded as open or the Final STH is another tree, `null` when nobody recorded whether the log is frozen |
| `path_id`, `vantage`, `trust_class` | non-empty strings | the receipt of the fetch that produced the head (invariant I6) |

## Unwalked range

| Key | Type | Meaning |
|---|---|---|
| `start`, `end` | integers, `0 <= start < end` | the half-open range |
| `reason` | one of the seven below | why it is not held |
| `detail` | non-empty string | the walk's own words for it |
| `path_id`, `vantage` | non-empty string or `null` | the receipt of the attempt, when one was made |
| `status` | integer 100-599 or `null` | the HTTP status in that receipt, when there was one |

| Reason | Source | Meaning |
|---|---|---|
| `unfetched` | no gap covers it | no recorded request asked for it: no walk is recorded, or the walk started later or targeted a smaller head. Carries no `path_id` and no `status` |
| `budget` | `GapState.BUDGET` | this monitor stopped; says nothing about the log |
| `transient` | `GapState.UNREACHABLE`, HTTP 500 or 503 | RFC 9162 section 5 paragraph 12 |
| `refused` | `GapState.UNREACHABLE`, HTTP 4xx | RFC 9162 section 5 paragraph 13, a problem with the request |
| `unreachable` | `GapState.UNREACHABLE`, any other status or none | a failed fetch whose receipt does not say which kind (`availability.FailureClass.UNKNOWN`) |
| `empty-within-tree` | `GapState.EMPTY_WITHIN_TREE` | an empty array inside the signed tree, legal under skew (RFC 9162 section 5.6 paragraph 9) |
| `conflict` | `GapState.CONFLICT` | the walk stopped because the log re-served a position differently; positions it had already stored are `held` |

A range a later pass filled is `held`: the store is what was read. A position a gap names is labelled by the
first gap that covers it. The classes are `availability.classify`'s, so the coverage index and the
availability audit cannot disagree about why a range failed.

## Example

The heads are signed by throwaway keys over synthetic leaves, and the receipts are test receipts; nothing here
was fetched from a real log. The partial and complete logs share their first four synthetic leaves, which is
why their `held_root_hash` values are equal. The four rows show every state.

```json
{
  "limits": [
    "unlogged issuance is invisible to CT by construction: this index never covers 'all certificates' (trust model section 9, invariant 8)",
    "only the logs listed here are described; a certificate in an unlisted log is outside this index",
    "an unwalked range is unread, not empty: a log may answer short, partially or with nothing under skew (RFC 9162 section 5.6 paragraphs 7-9)",
    "complete means the stored leaves' Merkle Tree Hash equals the signed root (RFC 9162 section 8.2 paragraph 4, step 5); no count of entries is ever read as completeness",
    "absence needs a complete walk on at least two independent path classes (trust model I5); cl.multi-path is open, so may_claim_absent is false in every row this producer writes",
    "coverage is stated under the head named in each row; entries the log added after that head are not described"
  ],
  "logs": [
    {
      "absence_basis": {
        "independent_path_classes": 0
      },
      "complete": false,
      "conflicted": false,
      "head": {
        "bootstrap": true,
        "final_sth": null,
        "path_id": "p-example",
        "root_hash": "53091fc1e1e983818290859de563db1b97b1ef29ad34cba0aa8485dc9c348a6d",
        "timestamp": 1700000000000,
        "tree_size": 1000,
        "trust_class": "local",
        "vantage": "local:example:loopback:unknown-as"
      },
      "held": [],
      "held_root_hash": null,
      "log_id": "1a025f6285834c7e65d8a537dfc8216aae652b68cf225c344fd5ba31241f4ffa",
      "may_claim_absent": false,
      "origin": "https://unwalked.example.test",
      "state": "unwalked",
      "unwalked": [
        {
          "detail": "no walk is recorded for this log",
          "end": 1000,
          "path_id": null,
          "reason": "unfetched",
          "start": 0,
          "status": null,
          "vantage": null
        }
      ]
    },
    {
      "absence_basis": {
        "independent_path_classes": 1
      },
      "complete": true,
      "conflicted": false,
      "head": {
        "bootstrap": true,
        "final_sth": null,
        "path_id": "p-example",
        "root_hash": "fdcefea998be89763c54d2a1d556b06b032e470438ac783c863dbbac82a1c1d9",
        "timestamp": 1700000000000,
        "tree_size": 4,
        "trust_class": "local",
        "vantage": "local:example:loopback:unknown-as"
      },
      "held": [
        [
          0,
          4
        ]
      ],
      "held_root_hash": "fdcefea998be89763c54d2a1d556b06b032e470438ac783c863dbbac82a1c1d9",
      "log_id": "2c31df3bbe33e083e00d4518c627d28191534cdcf7db14b273fe93560b7b176b",
      "may_claim_absent": false,
      "origin": "https://complete.example.test",
      "state": "complete",
      "unwalked": []
    },
    {
      "absence_basis": {
        "independent_path_classes": 1
      },
      "complete": false,
      "conflicted": false,
      "head": {
        "bootstrap": true,
        "final_sth": null,
        "path_id": "p-example",
        "root_hash": "79fea7190df9f670904910e02b848f828a1c9ebc72f9b4555c81e2e3c9a6fb8a",
        "timestamp": 1700000000000,
        "tree_size": 20,
        "trust_class": "local",
        "vantage": "local:example:loopback:unknown-as"
      },
      "held": [
        [
          0,
          4
        ]
      ],
      "held_root_hash": "fdcefea998be89763c54d2a1d556b06b032e470438ac783c863dbbac82a1c1d9",
      "log_id": "a485c344dea2a2e1995bc6e71f989d10a4c7e0c0d83c8fc424ced7ad0c7739fc",
      "may_claim_absent": false,
      "origin": "https://partial.example.test",
      "state": "partial",
      "unwalked": [
        {
          "detail": "HTTP 503 Service Unavailable for get-entries start=4",
          "end": 8,
          "path_id": "p-example",
          "reason": "transient",
          "start": 4,
          "status": 503,
          "vantage": "local:example:loopback:unknown-as"
        },
        {
          "detail": "HTTP 404 Not Found for get-entries start=8",
          "end": 12,
          "path_id": "p-example",
          "reason": "refused",
          "start": 8,
          "status": 404,
          "vantage": "local:example:loopback:unknown-as"
        },
        {
          "detail": "get-entries returned no entries inside tree size 20 (legal under skew; the head and this response disagree)",
          "end": 16,
          "path_id": "p-example",
          "reason": "empty-within-tree",
          "start": 12,
          "status": 200,
          "vantage": "local:example:loopback:unknown-as"
        },
        {
          "detail": "request budget of 4 exhausted",
          "end": 20,
          "path_id": null,
          "reason": "budget",
          "start": 16,
          "status": null,
          "vantage": null
        }
      ]
    },
    {
      "absence_basis": {
        "independent_path_classes": 0
      },
      "complete": false,
      "conflicted": false,
      "head": null,
      "held": [],
      "held_root_hash": null,
      "log_id": "da6f2420ba0997c23e7d5eb40ea036bafeaba3b6cbaffaeee02fa13d8720ec5b",
      "may_claim_absent": false,
      "origin": "https://nohead.example.test",
      "state": "no-head",
      "unwalked": []
    }
  ],
  "schema": "certledger.coverage-index/1"
}
```

## What a consumer does

1. Run `coverage.validate` on the document, or reimplement every check above, and refuse the whole document if
   any problem comes back. A partial read is not supported.
2. Read a log as inspected only when `state` is `complete`, and only under the head the row names. A newer head
   the consumer knows about is not covered; the range beyond `tree_size` is outside the index, not empty.
3. Carry every `unwalked` range through as unread, with its reason. Never show one as "no certificates", and
   never merge `budget` (we stopped) into `refused` or `transient` (the log did not answer).
4. Treat `no-head` as "this log is pinned and nothing is known about it", not as a log of size zero.
5. Make an absence statement only where `may_claim_absent` is `true`, and only about the logs listed. Today it
   is `false` in every row, because `cl.multi-path` is open. Even then the statement is "not in these logs under
   these heads", never "not issued": unlogged issuance is invisible to CT (trust model section 9).
6. Show the `limits` list with any figure taken from the index.

## What the owner must ratify

1. **The schema name** `certledger.coverage-index/1`, its four states and its seven reason classes. The
   seventh, `unreachable`, was not in the original list of six; it exists because `availability.classify`
   answers `UNKNOWN` for a failed fetch with no status, and filing that under `transient` or `refused` would
   be a guess.
2. **Whether to publish before `cl.fetch`.** The ROADMAP row warns that publishing a shape over an empty store
   fixes a contract by accident. Building it lets trustatlas write `ta.consume_index` against a validated shape;
   publishing it is a separate decision.
3. **The absence rule.** `may_claim_absent` here needs two independent path classes, as in
   `hostevidence._coverage`. `WalkReport.may_claim_absent` lets a single complete walk support absence, which is
   the "full-tree walk" half of I5's second sentence. The artifact follows the stricter reading until the owner
   says otherwise, and `absence_basis` already carries the count `cl.multi-path` will fill.
4. **Which head a row is stated under.** `coverage.document` takes the head from its caller; for a frozen log
   that should be `frozen.walk_target`'s Final STH. Whether the index states one head per log or one row per
   (log, head) is a `/2` question.
