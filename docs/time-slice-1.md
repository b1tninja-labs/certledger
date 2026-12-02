# `certledger.time-slice/1`

`certledger/timeslice.py` decides which logs can be read for one wall-clock window,
and counts the identities already in the index for the logs that closed.
`plan` takes the window and each log's declared Maximum Merge Delay, its cursor,
and its signed heads. `cohort` reads `leaves` in `certledger.query-index/1`.

Nothing here fetches, and nothing here deletes stored bytes. The harvest still
writes every certificate it walks. The retention page decides what the reader
keeps. It does not decide what the harvest writes.

`may_claim_absent` is false on every document. A count of closed logs that hold
an identity is a count of stored rows. A pending, unknown, or refused log stays
outside that count.

## When a log closes

The window is `[start_ms, end_ms)`, milliseconds since 1970-01-01, leap seconds
ignored, which is the unit of a v1 leaf timestamp (RFC 6962 section 3.2
paragraph 13 and section 3.4 paragraph 8).

A log closes when one signed head is dated at or after `end_ms` plus that log's
own MMD. RFC 9162 section 8.3 paragraph 7 checks an SCT against a signed tree
head dated after the SCT timestamp plus the MMD. The MMD is the one the log
declared (`certledger/logparams.py`). A missing MMD is `unknown`. A head that
is still earlier than the deadline leaves the log `pending`: the log was not
yet obliged to have merged a certificate accepted at `end_ms`.

The closing head is the earliest head that meets the deadline and whose
`tree_size` is at least the cursor. The read is `[cursor, tree_size)`. The
cursor for the next window is that `tree_size`. A newest head smaller than the
cursor is `refused`. A tree head does not shrink, and the plan does not move
the cursor backwards.

The cohort is the leaves in that range whose `timestamp_ms` falls in the
window. A leaf in the range dated before `start_ms` is `late`: it arrived with
this head and belongs to an earlier window. A leaf dated at or after `end_ms`
is `ahead` and belongs to a later window. A null `timestamp_ms` is `untimed`.
An index built before the column existed has nulls until it is rebuilt.

`seen_in` counts distinct identities by how many closed logs stored them in the
window. An identity stored in one closed log and in none of the others is the
`logs: 1` row. The other closed logs' stored ranges did not hold it.

## What has to outlive the certificate bytes

The plan's closing head (`tree_size`, `timestamp`, `root_hash`) and the cursor
are the batch boundary. `timestamp_ms`, `not_before_ms`, the identity, and the
issuer and subject key hashes are the row a metric still needs after the leaf
bytes are gone. A lookup pointer cannot recover the timestamp once the leaf is
gone. get-roots stays a separate clock: those lists are unsigned snapshots and
have no per-certificate merge delay.
