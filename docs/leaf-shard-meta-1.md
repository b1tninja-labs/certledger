# `certledger.leaf-shard-meta/1`: what a leaf-corpus shard covers

Every shard of the weak-key screening corpus (`cl.leaf-corpus`, HARVEST-PLAN.md "Leaf collection for weak-key
screening") travels with one `.meta.json` in this schema. The screener, emitm's `gpu_leaf_scan.py`, reads keys and
not certificates. This file is how it knows what a negative result covers. `certledger.leafmeta.validate` is the
schema in code, and `tests/test_leaf_meta.py` pins every refusal. When this file and `validate` disagree, `validate`
is right.

## Status

- **The schema is certledger's.** emitm's data-directory README names a `.meta.json` per segment but defines no
  fields. The name `certledger.leaf-shard-meta/1` is proposed by certledger and awaits the owner's ratification.
- **The shard's record layout is not decided yet.** curve_id values, flag bits, source encoding and shard size are
  with the owner. This meta does not depend on them.
- **Nothing is collected.** No bulk walk runs until the owner sets its logs, window and request budget.

## Rules it follows

These come from emitm's README and from certledger's trust model:

- **Written once.** A meta is never edited. A correction is a new meta with a later `written_utc`, whose
  `supersedes` is the SHA-256 of the meta it replaces.
- **Hashes before names.** The shard, the sources sidecar and each log are identified by digest. A file `name` or a
  `url` is a label beside the digest, never a substitute for it.
- **Hashes and counts only.** A meta carries no certificate, no key and no DER. Which certificates carried each key
  (precert and final, in every log) is listed in the sources sidecar, which stays in the local data directory with
  the shard and is never committed or published. Its retention is inside `cl.aup-review`.
- **No findings.** A meta states coverage and counts. Unknown keys are refused, so no `verdict` or `no_weak_keys`
  field can ride along. A recovered key goes to keyproof's register after disclosure, never into certledger.

## Fields

| Key | Meaning |
|---|---|
| `schema` | exactly `certledger.leaf-shard-meta/1` |
| `written_utc` | when this meta was written (`YYYY-MM-DDTHH:MM:SSZ`) |
| `supersedes` | null, or the SHA-256 of the meta this one replaces |
| `shard` | `sha256`, `bytes`, optional `name`, and `format`: `records` (fixed-width key records) or `pem` (concatenated PEM) |
| `sources` | the sidecar listing every certificate that carried each key: `sha256`, `bytes`, optional `name` |
| `tool` | `name`, `version` and the exact `command` that wrote the shard. A file whose provenance does not name its command is not evidence |
| `collected_at` | `first_utc` and `last_utc` of the collection. A corpus is a snapshot, so "no weak keys" can only ever be true as of a date |
| `logs` | each log by `log_id` (64 hex) and `url`. "All of CT" is not reproducible |
| `segments` | each index range `[start, end)` read from a log, with the signed `head` (`tree_size`, `root_hash`, `timestamp_ms`) it was read under, and `complete`. `complete` is true only when the segment is `[0, tree_size)` and its stored leaves hashed to that root, which is `walk.py`'s and `coverage.py`'s derivation |
| `window` | null, or the `notBefore` range filtered at corpus build. A walk is by log index, so the window filters the corpus, not the requests |
| `issuer` | null, or the issuer this per-issuer shard belongs to: `spki_sha256`, and `authenticated` (true when `attribution.py` proved it by signature, false when only the unsigned chain asserted it) |
| `curve_counts` | distinct keys per screenable curve (`P-256`, `P-384`). This must travel with every result: the screener reads P-384 only, so an issuer screened on P-384 has said nothing about its P-256 keys |
| `unscreenable` | distinct keys per class the screener cannot read: `P-521`, `rsa`, `compressed`, `unknown-curve`, `other`. These live in `pem` shards only |
| `total_leaves`, `distinct_keys`, `ca_certificates` | counts. The curve counts and the unscreenable counts sum to `distinct_keys`. CA certificates are counted apart, because leaves and CAs have very different expected key hygiene |
| `limits` | the shard's limits as plain text |

## Example

Synthetic values: no log, head or issuer here is real.

```json
{
  "ca_certificates": 1,
  "collected_at": {
    "first_utc": "2026-11-15T10:00:00Z",
    "last_utc": "2026-11-15T11:00:00Z"
  },
  "curve_counts": {
    "P-256": 0,
    "P-384": 6
  },
  "distinct_keys": 6,
  "issuer": {
    "authenticated": true,
    "spki_sha256": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
  },
  "limits": [
    "only these logs and segments; unlogged issuance is invisible to CT"
  ],
  "logs": [
    {
      "log_id": "abababababababababababababababababababababababababababababababab",
      "url": "https://ct.example.test/log/"
    }
  ],
  "schema": "certledger.leaf-shard-meta/1",
  "segments": [
    {
      "complete": true,
      "end": 10,
      "head": {
        "root_hash": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd",
        "timestamp_ms": 1793970166342,
        "tree_size": 10
      },
      "log_id": "abababababababababababababababababababababababababababababababab",
      "start": 0
    }
  ],
  "shard": {
    "bytes": 1024,
    "format": "records",
    "name": "p384-000.bin",
    "sha256": "abababababababababababababababababababababababababababababababab"
  },
  "sources": {
    "bytes": 2048,
    "name": "p384-000.sources.jsonl",
    "sha256": "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd"
  },
  "supersedes": null,
  "tool": {
    "command": "python tools/leaf_corpus.py ...",
    "name": "certledger",
    "version": "0.0.1"
  },
  "total_leaves": 9,
  "unscreenable": {},
  "window": {
    "not_before_from": "2025-01-01T00:00:00Z",
    "not_before_to": "2026-01-01T00:00:00Z"
  },
  "written_utc": "2026-11-15T12:00:00Z"
}
```
