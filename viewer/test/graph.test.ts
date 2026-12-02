import assert from "node:assert/strict";
import { test } from "node:test";

import { layoutGraph, nodesWithChildren, NODE_WIDTH } from "../src/graph.ts";
import type { TreeNode } from "../src/tree.ts";

const root = "11".repeat(32);
const child = "22".repeat(32);
const leaf = "33".repeat(32);

function node(spki: string, children: TreeNode[] = []): TreeNode {
  return {
    spki_sha256: spki,
    certificates: [spki],
    children: children.map((item) => ({ kind: "signed", node: item })),
  };
}

test("a closed node keeps its children out of the graph", () => {
  const tree = node(root, [node(child)]);
  const layout = layoutGraph([tree], new Set(), (item) => item.spki_sha256.slice(0, 4));
  assert.equal(layout.nodes.length, 1);
  assert.equal(layout.edges.length, 0);
  assert.equal(layout.nodes[0]?.childCount, 1);
  assert.equal(layout.nodes[0]?.expanded, false);
});

test("an open node places its child to the right and centered", () => {
  const tree = node(root, [node(child), node(leaf)]);
  const layout = layoutGraph([tree], new Set([root]), (item) => item.spki_sha256.slice(0, 4));
  const parent = layout.nodes.find((item) => item.spki === root);
  const children = layout.nodes.filter((item) => item.spki !== root);
  assert.ok(parent);
  assert.equal(children.length, 2);
  assert.equal(layout.edges.length, 2);
  for (const item of children) assert.equal(item.x, parent.x + NODE_WIDTH + 76);
  const top = Math.min(...children.map((item) => item.y));
  const bottom = Math.max(...children.map((item) => item.y));
  assert.ok(parent.y > top && parent.y < bottom);
});

test("nodes with children are the ones a filter opens", () => {
  const tree = node(root, [node(child, [node(leaf)])]);
  assert.deepEqual(nodesWithChildren([tree]), [root, child]);
});
