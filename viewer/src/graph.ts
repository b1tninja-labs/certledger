import type { TreeNode } from "./tree.ts";

/** Box size of one certificate node. The graph grows to the right as depth increases. */
export const NODE_WIDTH = 200;
export const NODE_HEIGHT = 48;
const GAP_X = 76;
const GAP_Y = 18;

export interface GraphBox {
  id: string;
  spki: string;
  sha: string;
  label: string;
  x: number;
  y: number;
  childCount: number;
  expanded: boolean;
}

export interface GraphLink {
  id: string;
  from: string;
  to: string;
  kind: string;
}

export interface GraphLayout {
  nodes: GraphBox[];
  edges: GraphLink[];
  width: number;
  height: number;
}

/** Every node that has a child, in walk order. A filter uses this to open the matching path. */
export function nodesWithChildren(nodes: readonly TreeNode[]): string[] {
  const found: string[] = [];
  const visit = (node: TreeNode): void => {
    if (node.children.length > 0) found.push(node.spki_sha256);
    for (const edge of node.children) visit(edge.node);
  };
  for (const node of nodes) visit(node);
  return found;
}

/**
 * Left-to-right layout of the certificates `expanded` has opened.
 * A closed node keeps its children out of the graph. The parent box sits on the
 * vertical middle of its open children.
 */
export function layoutGraph(
  roots: readonly TreeNode[],
  expanded: ReadonlySet<string>,
  labelOf: (node: TreeNode) => string,
): GraphLayout {
  const heights = new Map<string, number>();
  const measure = (node: TreeNode): number => {
    const open = expanded.has(node.spki_sha256) && node.children.length > 0;
    let height = NODE_HEIGHT;
    if (open) {
      let sum = 0;
      for (const edge of node.children) sum += measure(edge.node);
      if (node.children.length > 1) sum += GAP_Y * (node.children.length - 1);
      height = Math.max(NODE_HEIGHT, sum);
    }
    heights.set(node.spki_sha256, height);
    return height;
  };
  for (const root of roots) measure(root);

  const nodes: GraphBox[] = [];
  const edges: GraphLink[] = [];
  let serial = 0;
  const place = (node: TreeNode, depth: number, top: number, parent: string | null, kind: string) => {
    const open = expanded.has(node.spki_sha256) && node.children.length > 0;
    const id = `n${serial}`;
    serial += 1;
    const x = depth * (NODE_WIDTH + GAP_X);
    let y = top;
    if (open) {
      let cursor = top;
      const childTops: number[] = [];
      for (const edge of node.children) {
        childTops.push(cursor);
        place(edge.node, depth + 1, cursor, id, edge.kind);
        cursor += (heights.get(edge.node.spki_sha256) ?? NODE_HEIGHT) + GAP_Y;
      }
      const first = childTops[0] ?? top;
      const lastTop = childTops[childTops.length - 1] ?? top;
      const last = node.children[node.children.length - 1]?.node.spki_sha256 ?? "";
      const mid = (first + lastTop + (heights.get(last) ?? NODE_HEIGHT)) / 2;
      y = mid - NODE_HEIGHT / 2;
    }
    if (parent !== null) edges.push({ id: `${parent}-${id}`, from: parent, to: id, kind });
    nodes.push({
      id,
      spki: node.spki_sha256,
      sha: node.certificates[0] ?? "",
      label: labelOf(node),
      x,
      y,
      childCount: node.children.length,
      expanded: open,
    });
  };
  let cursor = 0;
  for (const root of roots) {
    place(root, 0, cursor, null, "");
    cursor += (heights.get(root.spki_sha256) ?? NODE_HEIGHT) + GAP_Y;
  }
  const width = nodes.reduce((max, node) => Math.max(max, node.x + NODE_WIDTH), NODE_WIDTH);
  const height = Math.max(cursor - (roots.length > 0 ? GAP_Y : 0), NODE_HEIGHT);
  return { nodes, edges, width, height };
}
