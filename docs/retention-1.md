# `certledger.retention/1`

This is the local store policy. `certledger/retention.py` reads and writes it.
The loopback reader serves it at `GET /admin` and accepts a replacement at
`POST /admin`. `GET /admin/check` answers what the policy would do with one
subject common name, its subject alternative names, one purpose and the class
flags. A browser that sends `text/html` gets the form. Any other client gets
the JSON document.

Saving the file does not delete stored certificates. A lookup pointer is the
floor: the crawl can still record where an entry lives. A rule chooses what
else is kept.

`may_claim_absent` is false on every document. The policy does not say a
certificate is missing from a log. `cl.aup-review` is still the gate on
publishing any of this.

## Rules

| `keep` | What the store keeps besides the lookup pointer |
|---|---|
| `body` | the certificate bytes |
| `days` | the certificate bytes for `keep_days` |
| `sample` | `sample_percent` percent of the certificate bytes, for `keep_days` |
| `index` | the lookup pointer only |

`keep_days` is a whole number from 1 to 36500 when `keep` is `days` or `sample`,
and null otherwise. `sample_percent` is a whole number from 1 to 100 when
`keep` is `sample`, and null otherwise.

`decide` collects every match and keeps the strongest. `body` outranks `days`,
`days` outranks `sample`, and `sample` outranks `index`. A longer day count
wins inside `days`. A higher percent wins inside `sample`, then a longer day
count. A tie prefers a domain, then a purpose, then a class. A domain set to
`index` does not weaken a class set to `body`.

Matches:

- A domain rule matches a name passed in `dns_names` and the subject common
  name. When `include_sans` is true it also matches a subject alternative name
  (`dNSName`). `*.example.com` matches one label under `example.com` and does
  not match `example.com` itself.
- A purpose rule matches that extended key usage. `anyExtendedKeyUsage` is
  that purpose only. It is not code signing.
- `subordinate-ca`, `self-issued-ca`, `code-signing` and `precert-signing`
  match when that flag is set. `other` always matches.

The starting file keeps subordinate CAs, self-issued CAs, code-signing
certificates and precertificate-signing certificates as bytes. It keeps
`timeStamping` and `OCSPSigning` as bytes. Everything else is a lookup pointer.
The domain list starts as package and distribution hosts, each kept as bytes.
`include_sans` starts true, so a watchlist name matches a certificate whose
subject alternative name lists that host even when the subject common name
does not. The admin page is where that list and that option change. The
domains section has a checkbox, `include_sans=1`. A posted form with the box
unchecked stores false. The check form sends `name` as the subject common name
and `san` as subject alternative names, separated by a comma or whitespace.
The page notes that those names count when the option is checked. The check
uses the flag saved in the policy file.

## Document

| Key | Meaning |
|---|---|
| `schema` | exactly `certledger.retention/1` |
| `classes` | one rule for each of the five class ids, and no others |
| `ekus` | purpose rules. `purpose` is the short name, or the dotted id when there is no short name |
| `domains` | domain rules. `name` is a reference name, or `*.` plus a reference name |
| `include_sans` | true or false. True matches subject alternative names against the domain list as well as the subject common name. A file that omits the key loads as true. The file this module writes always includes the key. Only a JSON boolean is accepted |
| `limits` | `local store only`, `saving does not delete stored bytes`, `single path` |
| `may_claim_absent` | false |

A purpose or domain object has `keep`, `keep_days` and `sample_percent` and no
other keys. Duplicate names and duplicate purposes are refused. String values
are scanned with `forbidden_strings` in `certledger/queryschema.py`.

`GET /admin` with no file yet returns this document and does not create the
file. `POST /admin` writes `retention.json` beside the query index unless
`--retention` names another path. The body is the document as JSON, or the
form from the page. A post whose `Origin` is present and is not this reader's
own `http://` host is refused, so a page on another site cannot save over the
file. A missing `Origin` is accepted.

`certledger.retention-decision/1` is the check result: `keep`, `keep_days`,
`sample_percent`, `chosen` (`source` and `value`), `matches`, `limits` and
`may_claim_absent`. A subject name, a subject alternative name, or a purpose
that does not canonicalise is grade `refused`.
