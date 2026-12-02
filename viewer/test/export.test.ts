import assert from "node:assert/strict";
import { test } from "node:test";

import { certificateFilename, certificatePem } from "../src/export.ts";

test("pem is a CERTIFICATE block with 64-character lines", () => {
  const der = Uint8Array.from({ length: 80 }, (_, index) => index);
  const pem = certificatePem(der);
  assert.equal(pem.startsWith("-----BEGIN CERTIFICATE-----\r\n"), true);
  assert.equal(pem.endsWith("-----END CERTIFICATE-----\r\n"), true);
  const body = pem
    .split("\r\n")
    .filter((line) => line !== "" && !line.startsWith("-----"));
  assert.equal(body[0]?.length, 64);
  assert.ok((body.at(-1)?.length ?? 0) > 0);
  assert.ok((body.at(-1)?.length ?? 0) <= 64);
  assert.deepEqual(Uint8Array.from(Buffer.from(body.join(""), "base64")), der);
});

test("the download name uses the common name", () => {
  assert.equal(
    certificateFilename([{ oid: "2.5.4.3", name: "CN", value: "Example CA" }], "crt"),
    "Example-CA.crt",
  );
  assert.equal(certificateFilename([], "der"), "certificate.der");
});
