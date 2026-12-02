import assert from "node:assert/strict";
import { test } from "node:test";

import {
  branchMatches,
  certificateLabel,
  certificateName,
  matchesQuery,
  readRoots,
  type CertificateName,
  type TreeNode,
} from "../src/tree.ts";

const subject = [
  { oid: "2.5.4.10", name: "O", value: "Example" },
  { oid: "2.5.4.3", name: "CN", value: "Example CA" },
];

test("a subject yields a common name and a distinguished name", () => {
  const name = certificateName(subject);
  assert.equal(name.cn, "Example CA");
  assert.equal(name.dn, "O=Example, CN=Example CA");
  assert.equal(name.selfIssued, false);
  assert.equal(certificateName(subject, subject).selfIssued, true);
  assert.equal(certificateLabel("ab".repeat(32), "cn", name), "Example CA");
  assert.equal(certificateLabel("ab".repeat(32), "dn", name), "O=Example, CN=Example CA");
});

test("the filter matches a name or a hash and keeps the path to a child", () => {
  const sha = "ab".repeat(32);
  const child = "cd".repeat(32);
  const name: CertificateName = { cn: "Example CA", dn: "CN=Example CA", selfIssued: false };
  const names = new Map<string, CertificateName>([[child, name]]);
  assert.equal(matchesQuery(sha, undefined, "example"), false);
  assert.equal(matchesQuery(sha, undefined, sha.slice(0, 4)), true);
  assert.equal(matchesQuery(child, name, "example"), true);
  const tree: TreeNode = {
    spki_sha256: "11".repeat(32),
    certificates: [sha],
    children: [
      {
        kind: "signed",
        node: { spki_sha256: "22".repeat(32), certificates: [child], children: [] },
      },
    ],
  };
  assert.equal(branchMatches(tree, "example", names), true);
  assert.equal(branchMatches(tree, "zzzz", names), false);
});

test("a tree document yields its roots", () => {
  const roots = readRoots({
    schema: "certledger.ca-tree/1",
    roots: [
      {
        spki_sha256: "11".repeat(32),
        certificates: ["aa".repeat(32)],
        children: [],
      },
    ],
  });
  assert.equal(roots?.length, 1);
  assert.equal(readRoots({ schema: "certledger.ca-tree/1" }), null);
});

test("a root-list count survives the read", () => {
  const sha = "aa".repeat(32);
  const roots = readRoots({
    schema: "certledger.ca-tree/1",
    roots: [
      {
        spki_sha256: "11".repeat(32),
        certificates: [sha],
        root_logs: [{ sha256: sha, logs: 2 }],
        children: [],
      },
    ],
  });
  assert.deepEqual(roots?.[0]?.root_logs, [{ sha256: sha, logs: 2 }]);
});
