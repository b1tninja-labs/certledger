# @certledger/viewer

A read-only X.509 certificate viewer. It decodes a DER certificate in the browser, with this package's own decoder, so a dialog can show the certificate without a Python server walking the bytes.

It does not verify the signature and it does not decide trust. A certificate that parses here may still be forged, expired, revoked, or issued by someone you should not trust. Nothing in this package fetches the network.

## Parse

```ts
import { parseCertificate } from "@certledger/viewer";

const certificate = parseCertificate(derBytes);
certificate.subject; // [{ oid, name, value }, ...] in DER order
certificate.serialHex;
certificate.notBefore; // 2026-11-17T15:04:05Z
certificate.subjectPublicKey; // { algorithmOid, algorithmName, bits, curve }
certificate.extensions; // [{ oid, name, critical, summary }, ...]
```

`parseCertificate` throws on an empty buffer, a truncated buffer, and any document that is not one complete certificate. A broken extension payload does not throw: that extension's `summary` is `could not parse`, and the rest of the certificate is still returned. An extension this decoder does not summarise has summary `unparsed (N octets)`.

Names use the short forms CN, O, OU, C, ST, and L. Any other attribute type keeps its dotted OID. `version` is the X.509 number 1, 2, or 3.

## Render

The host app supplies React. This package lists `react` and `react-dom` as peers.

```tsx
import { CertificateView } from "@certledger/viewer";

export function Page({ der }: { der: Uint8Array }) {
  return <CertificateView der={der} />;
}
```

`CertificateView` renders subject, issuer, serial, validity, public key, extensions (critical ones marked), and the signature algorithm. Serials and key identifiers use the `mono` class. The component only reads the `der` prop.

## Decoder limits

The decoder reads one definite-length DER value and keeps the original tag-length-value bytes. It refuses indefinite length, non-minimal lengths, and BER constructed strings. Nesting stops at 64 levels and a value stops at 4096 nodes.

## Not included

Signature verification, path building, trust anchors, OCSP, and CRLs as documents. Also left in the Python codec: CSR and CRL builders, SNMP framing, a DER writer, PEM, RFC 4518 name comparison, and the extension types this viewer does not summarise (name constraints, policy mappings, SCTs, and the rest). X.400 addresses and EDI party names are named when they appear in a subject alternative name, not expanded.
