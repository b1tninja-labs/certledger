# `certledger.leaf-coverage/1`: per issuer, log, window and curve

`leafcoverage.grade` writes this. It is the coverage fact for weak-key screening: one issuer, one log, one
window, and every curve counted in that window. `leafcoverage.validate` is the schema in code, and
`tests/test_leaf_coverage.py` pins the refusals. When this file and `validate` disagree, `validate` is right.

The screener (emitm's `gpu_leaf_scan.py`) reads P-384 only. A grade carries `curve_counts` so a later reader
can see which curves were counted. certledger holds that grade. A finding about a key belongs to keyproof,
after disclosure.

## Status

- The name `certledger.leaf-coverage/1` is proposed by certledger.
- A grade is computed from counts, a window, and, when the caller has one, a single
  `certledger.coverage-index/1` log row. It does not read a log and it does not recompute a Merkle tree.
- Capture that is still running is not a grade. An index the walk has not finished is unwalked.

## What the grade says

`walk` is `complete` only when the log has a non-empty signed head, the index window is `[0, tree_size)`,
`partial` is false, `unwalked` is empty, and a coverage-index log row passed with the grade is itself
complete. A gap, a short index window, `partial: true`, an empty tree, or a coverage-index row that is not
complete makes `walk` `unwalked`. No accepted head makes it `no-head`.

Unwalked means unread. It is never "no weak keys".

`covered` is true for a single case: curve `P-384`, `walk` `complete`, and a count greater than zero. That
means those keys are in the population the screener can read. It does not mean a screen has been run, and it
does not mean any key is strong or weak.

P-256 is a counted curve and it is not covered. The screener does not read it. An issuer whose counted keys
are all P-256, with `P-384` at zero, is not covered for P-384 either. A zero on the curve the screener reads
is not a screen of that curve.

`unscreenable` classes (`P-521`, `rsa`, `compressed`, `unknown-curve`, `other`) are not covered.

A `notBefore` pair on a whole-tree window names which certificates the counts include. It does not shrink the
index window. A short index window is partial: the complement is unwalked, because this grade does not know
what the issuer logged there.

`authenticated` false means the issuer SPKI is the one the unsigned chain asserted, not one attribution proved.
The grade keeps the label on the issuer it was given.

## Fields

| Key | Meaning |
|---|---|
| `schema` | exactly `certledger.leaf-coverage/1` |
| `issuer` | `spki_sha256` (64 lowercase hex) and `authenticated` |
| `log` | `log_id`, `origin` (no trailing slash), and `head` or null. `head` is `tree_size`, `root_hash`, `timestamp` |
| `window` | half-open index `start`/`end`, `partial`, and `not_before_from`/`not_before_to` (both null, or both `YYYY-MM-DDTHH:MM:SSZ` with from before to) |
| `walk` | `no-head`, `unwalked`, or `complete`, derived from the head, the window and `unwalked` |
| `unwalked` | half-open ranges outside the grade, each with a `reason`. A reason is a coverage-index reason, or `partial-window` for the complement of a short index window |
| `curve_counts` | distinct keys for exactly `P-256` and `P-384`. Both names are required, so a missing curve cannot be read as zero |
| `unscreenable` | distinct keys the screener cannot read. Empty when there are none |
| `curves` | one row per counted curve and each unscreenable class that was named: `curve`, `count`, `covered`, `reason` |
| `limits` | the grade's own limit text, the same sentences `leafcoverage.LIMITS` holds |

`reason` is one of `no-head`, `unwalked`, `unscreened`, `not-on-curve`, `screener-reads`. `covered` is true
only for `screener-reads`.

Unknown keys are refused. A field named `weak`, `strong`, `no_weak_keys` or `verdict` cannot ride along.

## Example

Synthetic values. This issuer's counted keys are all P-256. The index window is the whole signed tree, and
the grade still does not cover P-384.

```json
{
  "curve_counts": {
    "P-256": 5,
    "P-384": 0
  },
  "curves": [
    {
      "count": 5,
      "covered": false,
      "curve": "P-256",
      "reason": "unscreened"
    },
    {
      "count": 0,
      "covered": false,
      "curve": "P-384",
      "reason": "not-on-curve"
    }
  ],
  "issuer": {
    "authenticated": true,
    "spki_sha256": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
  },
  "limits": [
    "a grade is one issuer, one log, one window and each curve counted in it, and it says nothing about any other",
    "an unwalked range or a partial window stays unwalked, as in certledger.coverage-index/1, and is never 'no weak keys'",
    "the screener reads P-384 only, so curve_counts travel with every grade: P-256 is not covered, and a P-256-only issuer is not covered for P-384",
    "covered is true only for P-384 when the walk is complete and that count is greater than zero; it means those keys are in the population the screener can read, and it is not a statement that any key is strong or weak",
    "no verdict about any key is stored; findings belong to keyproof, after disclosure",
    "unlogged issuance is invisible to CT; this grade does not describe certificates that were never logged",
    "authenticated false means the issuer SPKI is the one the unsigned chain asserted, not one attribution proved",
    "this grade does not recompute a Merkle Tree Hash; walk is complete only when the window is the whole signed tree, no unwalked range was given, and a coverage-index log row, if given, is itself complete"
  ],
  "log": {
    "head": {
      "root_hash": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
      "timestamp": 1700000000000,
      "tree_size": 100
    },
    "log_id": "abababababababababababababababababababababababababababababababab",
    "origin": "https://ct.example.test/log"
  },
  "schema": "certledger.leaf-coverage/1",
  "unscreenable": {},
  "unwalked": [],
  "walk": "complete",
  "window": {
    "end": 100,
    "not_before_from": "2025-01-01T00:00:00Z",
    "not_before_to": "2026-01-01T00:00:00Z",
    "partial": false,
    "start": 0
  }
}
```
