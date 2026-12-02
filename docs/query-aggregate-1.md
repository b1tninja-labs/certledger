# `certledger.query-aggregate/1`

Counts of a stored harvest prefix. `certledger/queryrollup.py` writes the document and
`validate` checks it. `GET /aggregates` on the loopback reader returns it. The counts are
leaves read from preserve shards and tiles. Coverage is the preserve cursors beside those
directories. `may_claim_absent` is false, and every coverage log stays `complete: false`.

An empty prefix whose cursors have not stored anything is grade `not-in-stored-prefix`.
An empty read over a cursor that has stored something is grade `none-seen-partial`. A
reader with no rollup file yet returns grade `unbuilt` and `leaves` 0. None of these
grades says a certificate was never logged.

`by_issuer` is one row per issuer SPKI. `role` is `root` when the stored issuer
certificate asserts `cA` and is self-issued, `intermediate` when it asserts `cA` and the
issuer name differs from the subject, `precert-signer` when it carries the precertificate
signing EKU and does not assert `cA`, and `unlabelled` when the certificate was not in
the stored bytes. `by_issuer_role` sums those rows.

`by_tld` is the last label of each DNS subject alternative name. `example.co.uk` counts
as `uk`. A leaf with two last labels is counted in both, so those rows can sum to more
than `leaves`. Subject organization and country are the same kind of count. Issuer rows
are not: each leaf has one issuer.

`by_key_usage` is one row per asserted key-usage bit (`keyCertSign`, `digitalSignature`,
and the other names `KeyUsage.names` returns). `by_extended_key_usage` is one row per
extended key usage purpose, labelled `codeSigning`, `serverAuth`, and the other short
names, or the dotted OID when the purpose has no short name. A leaf with two bits is
counted in both. `subordinate_ca` counts leaves that assert `cA` and `keyCertSign` and
are not self-issued. `code_signing` counts leaves whose extended key usage lists
`codeSigning`. `anyExtendedKeyUsage` does not add to `code_signing`.

Common names are not in this document.

Build and serve:

```text
python tools/query_rollup.py --entries D:\data\certledger\entries --out D:\data\certledger\query\aggregates.json
python tools/query_serve.py --index D:\data\certledger\query\index.sqlite --entries D:\data\certledger\entries --aggregates D:\data\certledger\query\aggregates.json
```

Then open `http://127.0.0.1:8765/aggregates`. When `--aggregates` is omitted and
`aggregates.json` sits beside the index, the reader serves that file.
