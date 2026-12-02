# `certledger.query-answer/1`

This is the body a loopback reader returns for one query. `certledger/queryanswer.py` writes it and
`validate` checks it. The tables it reads are `certledger.query-index/1`, defined in
`certledger/queryschema.py`. The reader it serves is the one in `PLAN.md` ("Public surface"): an
entry, the certificates one issuer key logged, a name, a subject key, a serial, or the logs
themselves. Each response carries the coverage it was answered under.

An answer is not an absence. `may_claim_absent` is false on every document this module returns, and
on the embedded coverage copy. A log the caller marked `complete` is copied with `complete` false. An
empty result over a stored prefix is grade `none-seen-partial`. An empty result when the coverage
state is `not-walked` is grade `not-in-stored-prefix`. Neither grade says the certificate was never
logged. One stored prefix is one path, which is the second limit string. Publishing an absence waits
on `PLAN.md` open decision 4.

String values are scanned by `forbidden_strings` in `certledger/queryschema.py`. The key
`may_claim_absent` is the control. A sentence in a value cannot carry the claim the flag refuses.
`validate` rejects a document that contains any phrase that function reports.

The grade is derived. A caller cannot set it, and coverage flags `may_claim_absent` and `complete`
are not inputs to it.

## Grades

Checked in this order:

| Grade | When |
|---|---|
| `refused` | The query cannot be run: a digest is not 32 bytes, a serial is empty or not hex, `normalise_host` refuses the name, or a key-usage bit, purpose, or named filter is not one this reader knows. Hits are empty. |
| `observed` | At least one stored leaf matched. For kind `logs`, any coverage log has `stored_through` greater than zero. |
| `not-in-stored-prefix` | Nothing matched and the coverage state is `not-walked`. For kind `logs`, no coverage log has `stored_through` greater than zero. |
| `none-seen-partial` | Nothing matched and the state is anything else, including `partial`. |

A hit is `observed` even when the state is `not-walked`. A bad query is `refused` even when the prefix has leaves.

## Document

| Key | Meaning |
|---|---|
| `schema` | exactly `certledger.query-answer/1` |
| `query` | `kind` and `value`, both strings |
| `hits` | at most 200 hit objects (`HIT_CAP`), ordered by `log_slug` then `leaf_index` |
| `hit_count` | how many leaves matched, which may be greater than `len(hits)` |
| `truncated` | true only when `hit_count` is above 200, for every kind except `logs` |
| `coverage` | the caller's `certledger.query-cover/1` document, with the flags below forced |
| `grade` | one of the four grades |
| `may_claim_absent` | false |
| `limits` | exactly `stored prefix only`, then `single path` |

`truncated` is true exactly when a leaf query's `hit_count` is above 200, and then `hits` holds 200 rows. Below the cap, `len(hits)` equals `hit_count` and `truncated` is false.

Kind `logs` is the exception. `hits` is empty and `truncated` is false. `hit_count` is the number of coverage logs, not a count of omitted hit rows. `answer_logs` does not take a connection and does not read sqlite.

The embedded coverage copy keeps the caller's other fields. It sets `may_claim_absent` false and every log's `complete` false. Digest arguments are raw 32-byte values, not hex text. The query value is the lowercase hex of those bytes.

| Call | `query.kind` | `query.value` |
|---|---|---|
| `answer_identity(connection, identity, coverage)` | `identity` | lowercase hex, or `bytes.hex()` of the bytes when the length is not 32 |
| `answer_issuer(connection, issuer, coverage)` | `issuer` | same rule, matched against the `issuer` column |
| `answer_subject(connection, subject_spki, coverage)` | `subject` | same rule, matched against `subject_spki` |
| `answer_serial(connection, serial_hex, coverage)` | `serial` | one leading `0x` removed, then casefolded; refused when empty or not hex |
| `answer_name(connection, host, coverage)` | `name` | the reference name, or the original string when `normalise_host` refuses it |
| `answer_logs(coverage)` | `logs` | `""` |
| `answer_usage(connection, bit, coverage)` | `usage` | the bit name, such as `keyCertSign` |
| `answer_eku(connection, purpose, coverage)` | `eku` | the short name when one is known (`codeSigning`), otherwise the dotted purpose id |
| `answer_filter(connection, name, coverage)` | `filter` | `subordinate-ca` or `code-signing` |

`answer_serial` compares the normalised text to the `serial` column, which is stored lowercase. `answer_name` joins `names` to `leaves`. Exact hits are `names.name` equal to the reference. Wildcard hits are each name from `wildcard_parents` in `certledger/names.py`, excluding a leaf already returned as exact. The exclusion key is `(log_slug, leaf_index)`. `match` is `wildcard` only for those parent hits. Every other kind uses `exact`.

`answer_usage`, `answer_eku` and `answer_filter` read `usage_flags`. A key-usage row is `ku:<bit>`. An extended-key-usage row is `eku:<dotted oid>`. `subordinate-ca` is stored only when the signed certificate asserts `cA`, asserts `keyCertSign`, and is not self-issued. `code-signing` is the same set as `eku` `codeSigning` (`1.3.6.1.5.5.7.3.3`). `anyExtendedKeyUsage` is a purpose of its own and is not that set. The loopback paths are `/usage/<bit>`, `/eku/<purpose>`, `/filter/subordinate-ca` and `/filter/code-signing`. A hit's `log_slug` and `leaf_index` open that stored certificate at `/leaf/<log_slug>/<leaf_index>` (`certledger.leaf-view/1`).

## Hit

| Key | Meaning |
|---|---|
| `log_slug` | string |
| `leaf_index` | integer |
| `identity` | 64 lowercase hex digits |
| `entry_type` | string |
| `issuer` | 64 lowercase hex digits, or null |
| `issuer_authenticated` | boolean |
| `subject_spki_sha256` | 64 lowercase hex digits, or null |
| `serial` | string, or null |
| `subject_cn` | the subject common name, or null when the certificate has none. It is not a row in `names` |
| `names` | sorted list of strings, every indexed DNS name on that leaf |
| `match` | `exact` or `wildcard` |

## Example

One observed name. The coverage state is `partial`, so an empty result for this same coverage would be `none-seen-partial`. The log is not complete.

```json
{
  "schema": "certledger.query-answer/1",
  "query": {
    "kind": "name",
    "value": "www.example.com"
  },
  "hits": [
    {
      "log_slug": "example-log",
      "leaf_index": 3,
      "identity": "1111111111111111111111111111111111111111111111111111111111111111",
      "entry_type": "x509",
      "issuer": "2222222222222222222222222222222222222222222222222222222222222222",
      "issuer_authenticated": false,
      "subject_spki_sha256": "3333333333333333333333333333333333333333333333333333333333333333",
      "serial": "0a",
      "subject_cn": null,
      "names": ["www.example.com"],
      "match": "exact"
    }
  ],
  "hit_count": 1,
  "offset": 0,
  "truncated": false,
  "coverage": {
    "schema": "certledger.query-cover/1",
    "state": "partial",
    "may_claim_absent": false,
    "logs": [
      {
        "log_slug": "example-log",
        "kind": "entries",
        "stored_through": 8,
        "tree_size": 100,
        "complete": false
      }
    ]
  },
  "grade": "observed",
  "may_claim_absent": false,
  "limits": ["stored prefix only", "single path"]
}
```
