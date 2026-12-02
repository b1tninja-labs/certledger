# `certledger.ca-catalog/1`: CAs from stored chains

The artifact `certledger/catalog.py` writes and trustatlas's `ta.ca_catalog` reads. It lists the CA
certificates a set of stored Certificate Transparency entries showed, and how each issuer edge was
established. `catalog.validate` is that shape in code. When this file and `validate` disagree,
`validate` is right.

## Status

The name `certledger.ca-catalog/1` is certledger's, from the owner decision of 2026-11-15
(`cl.ca-catalog`, HARVEST-PLAN.md "Leaf collection for weak-key screening"). trustatlas does not fetch
from a log; it reads this file. A bulk walk still waits on the owner naming logs, window and budget.
Adding or renaming a field makes a `/2`.

## What an edge means

Trust model I2: authenticity comes only from a log signature over a pinned key. `extra_data` is not
covered by that signature. `attribution.py` checks signatures over the stored bytes.

| `kind` | Meaning |
|---|---|
| `signed` | `attribution` verified that signature over the stored bytes |
| `chain-asserted` | the unsigned chain stated this issuer, and the signature check did not verify it |

A chain-asserted edge is not evidence of who issued the certificate. A sub-CA that appears only in
`extra_data` is still listed: that is where sub-CAs that were never logged as entries of their own show
up. `where` says which bytes they were.

## Document

| Key | Meaning |
|---|---|
| `schema` | exactly `certledger.ca-catalog/1` |
| `written_utc` | when this file was written (`YYYY-MM-DDTHH:MM:SSZ`) |
| `limits` | the canonical lines from `catalog.LIMITS`, then any note about a partial read |
| `tool` | `name`, `version`, and the `command` that wrote the file |
| `logs` | each log by `log_id` (64 lowercase hex) and `url` |
| `entries_read` | how many stored entries were offered to the builder. Not a tree size |
| `cas` | one object per distinct certificate |

Unknown keys are refused. `trusted` cannot ride along.

## CA

| Key | Meaning |
|---|---|
| `spki_sha256` | SHA-256 of the stored SubjectPublicKeyInfo, 64 lowercase hex. The join key |
| `sha256` | SHA-256 of the certificate bytes |
| `der_bytes` | length of those bytes |
| `der_b64` | the bytes, base64, when `der_bytes` is at most 256 KiB. Required then, forbidden above that |
| `ca` | basicConstraints cA is true |
| `psc` | the certificate carries the Precertificate Signing Certificate EKU. True only when that EKU was read |
| `sightings` | `{log_id, index, where}` for every entry whose stored bytes included this certificate |
| `issuers` | one object per `(issuer SPKI, kind)`, which may be empty when the chain ended on this certificate |

`index` is the log index of the entry that showed the CA. It is not a claim that the CA is the leaf at
that index. `where` is `entry` when the bytes are the tree-authenticated certificate, and `chain` when
they are `extra_data`. A row is a CA only when `ca` or `psc` is true. When `der_b64` is present,
`validate` recomputes both digests and both flags from it. Above the cap, the digests and flags are not
recomputed.

An issuer object's `showings` are the log indices where that edge was seen. Each showing must be an
index where the CA itself was seen.

## Example

Synthetic certificates. No log here is a real one. Both rows were seen only in `extra_data` (`where` is
`chain`). The row with an empty `issuers` list is the root the chain ended on: attribution does not check
that final certificate's own signature, so there is no issuer edge. The other row is the sub-CA. The chain
named the root as its issuer and that signature did not verify, so the edge is `chain-asserted`.

```json
{
  "cas": [
    {
      "ca": true,
      "der_b64": "MIIBTjCB9aADAgECAhQ/kSuS5t7KuVOpGl/bgvSaEOpssTAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJjZXJ0bGVkZ2VyIHRlc3QgQ0EwHhcNMjYxMTE1MTk0NjM4WhcNMjcxMTE2MTk0NjM4WjAdMRswGQYDVQQDDBJjZXJ0bGVkZ2VyIHRlc3QgQ0EwWTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQnKyGN+VDmhFbHBMSY1PaARut+7pS6hdm/YPAz6AtU3jKFsBUFLHN0Je/Kd5Ajx3Tf2BR+iQvYrmvVUO7Hl40foxMwETAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIAUmIpi8eXAH+jso+/Uh0LoLF0HD7o8mjfVHAqcwxrxVAiEAmby1oMxg+Hzh1xiQFsSUX3V8JvPHMK2sYOXxw+YXjv8=",
      "der_bytes": 338,
      "issuers": [],
      "psc": false,
      "sha256": "207a7919b91cbdeaf1f676178707c9e1d04d2a758cde7443de09c7a3c738a51c",
      "sightings": [
        {
          "index": 4,
          "log_id": "abababababababababababababababababababababababababababababababab",
          "where": "chain"
        }
      ],
      "spki_sha256": "410c3c33c6ec867b6e49f752fc7796ed935dc157fe5478937282cdf073dff080"
    },
    {
      "ca": true,
      "der_b64": "MIIBUDCB9qADAgECAhRRdBgFFCilbjNhRME83Wy/aJt0LDAKBggqhkjOPQQDAjAdMRswGQYDVQQDDBJjZXJ0bGVkZ2VyIHRlc3QgQ0EwHhcNMjYxMTE1MTk0NjM4WhcNMjcwMjE0MTk0NjM4WjAeMRwwGgYDVQQDDBNzdWItY2EuZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAET8zvSYi9TkMIkQzblAlcpQgoB3mC0UKuvmq5Zg5QHo7kRK11DiXQRkWgSi336gGvj00x9Y/4gQJYWda4WKMA+qMTMBEwDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNJADBGAiEAsGMpQSEPDW80eWZvQqFYKpXtUbT7uQPseGN3zJDGatoCIQCZvR/9DzL5YKs8XCRUpUoH5oKeiZ086y+gK9SOFTbOdA==",
      "der_bytes": 340,
      "issuers": [
        {
          "kind": "chain-asserted",
          "showings": [
            {
              "index": 4,
              "log_id": "abababababababababababababababababababababababababababababababab"
            }
          ],
          "spki_sha256": "410c3c33c6ec867b6e49f752fc7796ed935dc157fe5478937282cdf073dff080"
        }
      ],
      "psc": false,
      "sha256": "1bc24c971bca8033444f0b8526590ae02e47b718a1b25f098a9d3011bdc2681c",
      "sightings": [
        {
          "index": 4,
          "log_id": "abababababababababababababababababababababababababababababababab",
          "where": "chain"
        }
      ],
      "spki_sha256": "483bcf875b1ffa617986d6cd5dc4ce03622356e79a70acb1d60ab3748e30213f"
    }
  ],
  "entries_read": 1,
  "limits": [
    "an issuer edge is signed only when attribution verified that signature over the stored bytes",
    "a chain-asserted edge is the order unsigned extra_data stated; trust model I2: an unsigned chain proves nothing about who issued what",
    "where=chain means the certificate bytes were extra_data, which the log signature does not cover; where=entry means the tree-authenticated certificate",
    "index is the log index of the entry whose stored bytes showed the CA, not a claim that the CA is that leaf",
    "this catalog is the CAs in the entries it read, not every CA and not unlogged issuance",
    "cA and the Precertificate Signing Certificate EKU are read from the certificate; no trust store and no program list is consulted",
    "a certificate over the DER cap is SHA-256 and SPKI SHA-256 only; validate cannot recompute those digests or the flags",
    "example only: synthetic certificates, not a log"
  ],
  "logs": [
    {
      "log_id": "abababababababababababababababababababababababababababababababab",
      "url": "https://ct.example.test/log/"
    }
  ],
  "schema": "certledger.ca-catalog/1",
  "tool": {
    "command": "python -c example",
    "name": "certledger",
    "version": "0.0.1"
  },
  "written_utc": "2026-11-16T12:00:00Z"
}
```
