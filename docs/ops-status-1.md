# `certledger.ops-status/1` and `certledger.index-status/1`

`certledger/opsstatus.py` stores operator controls and builds the two documents
the loopback reader serves. The file holds the controls only. Leaf counts are
computed when the document is built, from the coverage document and the
aggregates document the caller passes. They are not a second copy of the harvest.

A pause is a record. The harvest tools do not read this file. A pause does not
stop a crawl and does not delete stored bytes.

`cl.aup-review` is still the gate on publishing any of this. These pages are
the ones a person reads on the loopback reader.

## File

`tools/query_serve.py --retention` places `ops-status.json` in that file's
directory. `--status` names another path. When neither flag is set, the page
still renders from coverage and aggregates, and a post says no status file is
configured.

| Key | Meaning |
|---|---|
| `schema` | `certledger.ops-status/1` |
| `note` | operator note, plain text, at most 256 characters, no control characters |
| `logs` | `{slug, paused, note}`. `paused` is true or false. `slug` is a preserve directory name: a letter or digit, then up to 63 more of those or `-` |
| `may_claim_absent` | false |

Unknown keys are dropped, including leaf counts and `stored_through`. An
unpaused log with an empty note is not stored. A bad slug or a note that fails
the character rule is refused and the file is left unchanged. A missing file
loads as an empty note and no logs. Saving does not delete stored bytes.

`POST /admin/status` is `application/x-www-form-urlencoded`. Fields are `note`,
`log.<slug>.paused` (checkbox value `1`; a box that is left off means false) and
`log.<slug>.note`. Any other content type is refused. The origin check is the
same one the retention page uses.

## Admin document

`GET /admin/status` returns this document to a client that does not ask for
HTML. A browser that sends `text/html` gets the form. The document merges the
controls with coverage and aggregates.

| Key | Meaning |
|---|---|
| `schema` | `certledger.ops-status/1` |
| `note` | the stored operator note |
| `state` | coverage `state`, or `unbuilt` when no coverage was passed |
| `limits` | `A pause does not stop a crawl and does not delete stored bytes.` |
| `logs` | one row per coverage log, then any control whose slug is not in coverage. A coverage row takes `paused` and `note` from the matching control, or false and empty. A control-only row has kind `unknown`, `stored_through` 0, `tree_size` null and `complete` false |
| `counts` | `leaves`, `grade` and `by_issuer_role` when the aggregates document is `certledger.query-aggregate/1`. Otherwise `leaves` 0 and grade `unbuilt` |
| `may_claim_absent` | false |

Each log has `slug`, `kind`, `stored_through`, `tree_size`, `complete`,
`paused` and `note`. `complete` is false. A cursor is a budget, not a proof,
including when `stored_through` equals `tree_size`.

The page heading is Index status. The form posts to `/admin/status`. The
retention page links here. Every log is incomplete, this is one stored prefix,
and a pause does not stop a crawl.

## Public document

`GET /status` returns `certledger.index-status/1`. There is no post.

| Key | Meaning |
|---|---|
| `schema` | `certledger.index-status/1` |
| `state` | coverage `state` (`partial` or `not-walked`), or `unbuilt` when no coverage was passed |
| `logs` | `slug`, `kind`, `stored_through`, `tree_size`, `complete` false. Pause records and operator notes are left on the admin document |
| `counts` | the same `leaves`, `grade` and `by_issuer_role` summary. When aggregates exist, `by_tld` is at most 20 rows, highest count first, and `tld_truncated` is true when more existed |
| `may_claim_absent` | false |

The page is titled Index status. It says this is the stored prefix on one path
and does not say a certificate is missing from a log. The nav links it beside
Counts.
