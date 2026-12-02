# `certledger.retention/1`

This is the local store policy. `certledger/retention.py` reads and writes it.
The loopback reader serves it at `GET /admin` and accepts a replacement at
`POST /admin`. `GET /admin/check` answers what the policy would do with one
subject common name, its subject alternative names, one purpose, the class
flags and one issuer key (`issuer`, 64 lowercase hex characters). A browser
that sends `text/html` gets the form. Any other client gets the JSON document.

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
count. A tie prefers a domain, then an issuer watch, then a purpose, then a
class. A domain set to `index` does not weaken a class set to `body`. An
issuer watch set to `index` does not weaken a class set to `body`. An issuer
watch set to `body` does not weaken anything else. It can only raise the keep, the same way a
domain rule can.

Matches:

- A domain rule matches a name passed in `dns_names` and the subject common
  name. When `include_sans` is true it also matches a subject alternative name
  (`dNSName`). `*.example.com` matches one label under `example.com` and does
  not match `example.com` itself.
- A purpose rule matches that extended key usage. `anyExtendedKeyUsage` is
  that purpose only. It is not code signing.
- `subordinate-ca`, `self-issued-ca`, `code-signing`, `precert-signing` and
  `opaque` match when that flag is set. `opaque` is an entry the reader cannot
  frame. `other` always matches. A submission a log does not append is not an
  entry, and `decide` is not called for it.
- An issuer watch matches when `issuer_spki` is that `spki`. The same keep
  values as a domain apply.

The starting file keeps subordinate CAs, self-issued CAs, code-signing
certificates and precertificate-signing certificates as bytes. Subordinate CAs
and self-issued CAs are kept as bytes with no day limit. It keeps
`timeStamping` and `OCSPSigning` as bytes. An entry the reader cannot frame
is a sample: 10 percent, for 90 days, and at most `opaque_budget_gib`
gibibytes of the newest such bytes. That budget starts at 4. A submission a
log does not append never becomes an entry, so the sample cannot include it.
Everything else is a lookup pointer.
The domain list starts with `example.org`, the reserved documentation name. It also
includes the landscape critical hosts from pkgtrust collection `20261117-focus-full`
(the shared, key-server, and origin groups) and the package and distribution hosts.
Each is kept as bytes. A host of three or more labels also keeps its parent and
one label under that parent: `www.kernel.org` keeps `kernel.org` and
`ftp.kernel.org`, and it does not keep `a.b.kernel.org`. `example.org` is stored
first. Every other domain name is stored in alphabetical order.
`include_sans` starts true, so a watchlist name matches a certificate whose
subject alternative name lists that host even when the subject common name
does not. The admin page is where that list and that option change. The
domains section has a checkbox, `include_sans=1`. A posted form with the box
unchecked stores false. The check form sends `name` as the subject common name
and `san` as subject alternative names, separated by a comma or whitespace.
The page notes that those names count when the option is checked. The check
uses the flag saved in the policy file.

`pins` starts empty. A pin follows attributes taken from one certificate: the
certificate itself (`identity` or `sha256`), its subject common name, its key
(`subject_spki`), certificates that key issues (`descendants`), the same issuer,
or DNS names. A later certificate matches when any stored attribute matches.
A pin can only raise the keep. The certificate page posts the checked
attributes to `POST /pin`. The retention page lists the pins and can drop one
by setting its keep to no rule. A file that omits `pins` loads as an empty
list. At most 64 pins.

`issuers` starts empty. A watch keeps certificates whose issuer is that key,
for as long as the rule says, and the CA classes themselves stay kept as bytes
unless someone changes those two rows. The admin form edits the list. One row
is the SPKI, the keep select, days and the sample percent, plus a blank row to
add one. Saving still does not delete stored bytes. `GET /admin/check` accepts
`issuer` as that hex. A policy file that omits `issuers` loads as an empty
list, so a saved policy from before issuer watches still loads.

## Document

| Key | Meaning |
|---|---|
| `schema` | exactly `certledger.retention/1` |
| `classes` | one rule for each class id. `opaque` may be omitted and then loads as the starting sample. Any other missing id, or an unknown id, is refused |
| `ekus` | purpose rules. `purpose` is the short name, or the dotted id when there is no short name |
| `domains` | domain rules. `name` is a reference name, or `*.` plus a reference name |
| `issuers` | issuer watches. `spki` is 64 lowercase hex characters, the SHA-256 of the issuer subject public key. At most 64. A duplicate SPKI is refused. A file that omits the key loads as an empty list. The file this module writes always includes the key |
| `pins` | follow rules built from one certificate. At most 64. A file that omits the key loads as an empty list. The file this module writes always includes the key |
| `include_sans` | true or false. True matches subject alternative names against the domain list as well as the subject common name. A file that omits the key loads as true. The file this module writes always includes the key. Only a JSON boolean is accepted |
| `opaque_budget_gib` | a whole number from 1 to 64. The cap, in gibibytes, on the unreadable sample. The newest bytes are the ones kept. A file that omits the key loads as 4. The file this module writes always includes the key |
| `limits` | `local store only`, `saving does not delete stored bytes`, `single path` |
| `may_claim_absent` | false |

A purpose, domain or issuer object has `keep`, `keep_days` and `sample_percent`
and no other keys besides its name, purpose or `spki`. Duplicate names,
duplicate purposes and duplicate SPKIs are refused. String values
are scanned with `forbidden_strings` in `certledger/queryschema.py`.

`GET /admin` with no file yet returns this document and does not create the
file. `POST /admin` writes `retention.json` beside the query index unless
`--retention` names another path. The body is the document as JSON, or the
form from the page. A post whose `Origin` is present and is not this reader's
own `http://` host is refused, so a page on another site cannot save over the
file. A missing `Origin` is accepted.

A name search on `GET /name/<text>` is counted in `search-demand.json` beside
the retention file. Hits and misses both count. A name asked for three times
becomes a `demand` match: `decide` keeps those certificate bytes for 90 days,
and a domain rule that keeps the bytes outright still wins. `GET /searches`
is the list. `GET /searches/rescan` reads the stored index for those names and
returns the leaves to keep, plus the names that still have no leaf in this
index. The rescan does not fetch a log. A name with no leaf here is not a
claim about the log. The next harvest is what can fill it.

`certledger.retention-decision/1` is the check result: `keep`, `keep_days`,
`sample_percent`, `chosen` (`source` and `value`), `matches`, `limits` and
`may_claim_absent`. A subject name, a subject alternative name, or a purpose
that does not canonicalise is grade `refused`.
