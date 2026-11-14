# `certledger.host-chain/1`: what a host presented, once, with its bytes

This is the artifact `certledger/endpoint.py` writes and trustatlas's `ta.host_chain_in` and `ta.host_reach`
read. It records the certificate chain a TLS server presented to one handshake. It does not say that the chain
is valid, trusted or the host's real chain. The module docstring explains why. This file gives the shape a
consumer can rely on. `endpoint.validate` is that shape in code, and `tests/test_tls_observe.py` pins every
refusal it makes. When this file and `validate` disagree, `validate` is right and this file is the bug.

## Status of the contract

- **Name and statuses.** PORTFOLIO.md section 9 item 15 ("Transparency and endpoints, round 2", recorded
  2026-11-13) says the artifact name `certledger.host-chain/1` is ratified, together with the sixth status
  `limit`. trustatlas's roadmap uses the short form `host-chain/1`. The `schema` field must carry the full
  string, and `validate` refuses the short one.
- **Not yet decided by the owner** (ROADMAP rows `cl.tls-observe-live` and `cl.tls-observe-driver`): the vantage
  point and host list for a live run, and when that run happens. No row in any artifact has come from a
  third-party host so far.
- **Changes.** Adding, removing or renaming a status or a field makes a new schema, `/2`. A consumer that reads
  `/1` should refuse a document whose `schema` it does not know.

## Document

| Key | Type | Meaning |
|---|---|---|
| `schema` | string | exactly `certledger.host-chain/1` |
| `limits` | non-empty list of strings | what the run did not do, stated as text a reader sees (peer-asserted, one handshake per host, the retention caps, the SCT channels observed) |
| `rows` | list of row objects | one per (host, port), sorted by host then port when `endpoint.document` writes them |

Any other key is refused. Two rows for the same host and port are refused too. "The same" compares host names
case-insensitively and without a trailing dot, the way `ObservationRun` does, because the run allows one
handshake per host.

## Row

Every row has these fields:

| Key | Type | Meaning |
|---|---|---|
| `host` | string | the name as it was asked, verbatim. It may be empty only on a `skipped` row, because a hostile name is recorded as it was given |
| `port` | integer 1-65535 | the TCP port |
| `status` | one of the six below | how the attempt ended |
| `peer_asserted` | `true`, always | everything in the row except `peer_address` is what the peer said |
| `tls_verified` | `false`, always | verification was off and no trust store was loaded |
| `path_id` | non-empty string | the receipt's path (trust model invariant 6) |
| `vantage` | non-empty string | the receipt's vantage label |
| `started_utc` | `YYYY-MM-DDTHH:MM:SSZ` | when the attempt began, in UTC |
| `duration_ms` | integer >= 0 | how long the attempt took |

Some rows also have these fields:

| Key | Type | Present when |
|---|---|---|
| `detail` | non-empty string | every status except `captured`: why the attempt ended that way |
| `peer_address` | string | a socket was connected. It is never present on `skipped`, and required on `captured`. This process checked it (`Transport.connect`, then again after TLS); the peer did not supply it |
| `tls_version` | string | the handshake completed. Required on `captured` |
| `chain_length` | integer >= 1 | `captured` (must equal the number of certificates) and `limit` (required: the count that went past the cap). Never on any other status |
| `certificates` | list | `captured` only, and never empty there |
| `embedded_sct_log_ids` | list of 64-digit lowercase hex | `captured` only. Each is the log ID of one SCT embedded in the certificate at position 0. A list that is present but empty means the certificate had no SCT *extension entries*: it says nothing about SCTs delivered by the TLS extension or an OCSP staple, which the observer never requests (see below). A missing field means the extension could not be read, which is not the same as "no SCTs". The log IDs are listed, not validated |

## SCT channels

A server can deliver SCTs three ways (RFC 6962 section 3.3 paragraph 1): embedded in the certificate, in the `signed_certificate_timestamp` TLS extension, or in a stapled OCSP response; RFC 9162 adds `transparency_info`. Only the first needs nothing from the client. The observer's ClientHello requests none of the others, so a server must not send them (RFC 6962 section 3.3.1 paragraph 3, RFC 6066 section 8 paragraph 16, RFC 9846 section 4.5.1 paragraph 6), and a row says nothing about them. RFC 9162 section 8.1.6 paragraph 2 forbids evaluating CT compliance from such a handshake, so no row or consumer may call a host compliant or non-compliant from this artifact. The `limits` list states this; `certledger/sctchannels.py` derives it from the ClientHello actually sent.

## Statuses

| Status | Meaning | Certificates |
|---|---|---|
| `captured` | the handshake completed and the peer presented a chain within the caps | required, with raw bytes |
| `refused` | the name did not resolve, the connection was refused, or the address check failed | none |
| `timeout` | the connect or the handshake did not finish in time | none |
| `no_tls` | the peer answered, but not with TLS, or it presented no certificate | none |
| `skipped` | this process chose not to dial: a name that is not a DNS reference, or a budget | none, and no `peer_address` |
| `limit` | the peer presented more than 32 certificates, or one larger than 1 MiB. The row records the count and keeps none of them, because a truncated chain presented as complete would be the worse failure | none, and `chain_length` required |

## Certificate

| Key | Type | Meaning |
|---|---|---|
| `position` | integer | its place in the order the peer sent, from 0. The positions must run 0, 1, 2 and so on |
| `der_b64` | string | the bytes exactly as the peer sent them, base64-encoded (no larger than 1 MiB once decoded) |
| `sha256` | 64 lowercase hex | SHA-256 of those bytes |
| `spki_sha256` | 64 lowercase hex, or `null` | SHA-256 of the DER SubjectPublicKeyInfo, as asn1core frames it. `null` means asn1core could not frame the certificate: its bytes are still kept, and the join reports it as unread |

`validate` decodes `der_b64` and recomputes both digests. A row whose `spki_sha256` does not match its bytes is
refused, and so is one that gives a digest for bytes asn1core cannot frame. That digest is the key trustatlas
joins on, so a join must never rest on a digest it cannot recompute.

Position 0 is whatever the peer sent first. Both TLS 1.3 and DANE require the sender's own certificate to come
first (RFC 9846 section 4.5.1 paragraph 7, which obsoletes RFC 8446; RFC 7671 section 5.2.2 paragraph 2). A peer
that breaks that rule is recorded in the order it used, not reordered.

## Example

The captured certificate here is a self-signed P-256 certificate built for this example. The addresses come
from TEST-NET-1. Nothing in this example was observed from a real host.

```json
{
  "limits": [
    "peer-asserted: the chain is what the peer presented, with verification off and no trust store loaded",
    "one handshake per host per run",
    "at most 32 certificates of 1048576 octets each are retained; past that the row is `limit`",
    "SCTs: only the X.509 certificate-extension channel is observed; the ClientHello requests neither signed_certificate_timestamp(18), status_request(5) nor transparency_info(52), so a server must not send SCTs by those channels, their absence says nothing about the host, and no CT compliance is evaluated"
  ],
  "rows": [
    {
      "certificates": [
        {
          "der_b64": "MIIBGjCBwaADAgECAgEBMAoGCCqGSM49BAMCMBcxFTATBgNVBAMMDGV4YW1wbGUudGVzdDAeFw0yNjExMDEwMDAwMDBaFw0yNjEyMDEwMDAwMDBaMBcxFTATBgNVBAMMDGV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABFzUzsxCSJ6Y7T/3FJgFH3gPNkhtTUTYZ9mYGFeE59pX7vcaQNamrRE9R7vzEQvxGFw65GMxerAGcwQ6vLzUBUswCgYIKoZIzj0EAwIDSAAwRQIhAIPdu/t/NGd3xYIuomo8s8LbkN2AJolERFl/520cwwaiAiAU6ZGwkloE8TxDAM1ZJGxu65nhkqy1me79lP+rpXF8nw==",
          "position": 0,
          "sha256": "e4f330e4daeca856512c259d5fafbc39b84cbd368c9b282e633557cb121a0b5d",
          "spki_sha256": "7dbe89271c41e3002a03bb35f42de82ac6c6b10c59c36c64795f07059cf81fa6"
        }
      ],
      "chain_length": 1,
      "duration_ms": 41,
      "embedded_sct_log_ids": [],
      "host": "example.test",
      "path_id": "tls-observe",
      "peer_address": "192.0.2.10",
      "peer_asserted": true,
      "port": 443,
      "started_utc": "2026-11-14T00:00:00Z",
      "status": "captured",
      "tls_verified": false,
      "tls_version": "TLSv1.3",
      "vantage": "local/example"
    },
    {
      "detail": "ConnectionRefusedError: [Errno 111] Connection refused",
      "duration_ms": 2,
      "host": "closed.example.test",
      "path_id": "tls-observe",
      "peer_asserted": true,
      "port": 443,
      "started_utc": "2026-11-14T00:00:00Z",
      "status": "refused",
      "tls_verified": false,
      "vantage": "local/example"
    },
    {
      "chain_length": 40,
      "detail": "the peer presented 40 certificates; at most 32 are retained",
      "duration_ms": 88,
      "host": "huge.example.test",
      "path_id": "tls-observe",
      "peer_address": "192.0.2.11",
      "peer_asserted": true,
      "port": 443,
      "started_utc": "2026-11-14T00:00:00Z",
      "status": "limit",
      "tls_verified": false,
      "tls_version": "TLSv1.2",
      "vantage": "local/example"
    }
  ],
  "schema": "certledger.host-chain/1"
}
```

## What a consumer does

1. Run `endpoint.validate` on the document, or reimplement every check above, and refuse the whole document if
   any problem comes back. A partial read is not supported.
2. Join on `spki_sha256` only for `captured` rows and only after recomputing it. A `null` is reported as unread,
   never as "not in any store".
3. Carry every other status through as its own outcome. A `refused`, `timeout`, `no_tls`, `skipped` or `limit`
   row says nothing about which stores trust the host. In particular, `limit` must not be shown as `refused`.
4. Never present a row as a verified chain. The artifact records what was presented, not a verdict.
