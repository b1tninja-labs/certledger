import { selfIssued, type NameAttribute } from "asn1wire";

/** A subject name decoded in this page. `cn` is empty when the subject has no CN. */
export interface CertificateName {
  cn: string;
  dn: string;
  /** Issuer and subject decoded to the same attributes. The signature was not checked. */
  selfIssued: boolean;
}

export interface TreeNode {
  spki_sha256: string;
  certificates: string[];
  children: TreeEdge[];
  /** How many captured get-roots lists include a chain-ending certificate. */
  root_logs?: { sha256: string; logs: number }[];
}

export interface TreeEdge {
  kind: string;
  node: TreeNode;
}

export type NameMode = "cn" | "dn";

export function certificateName(
  attributes: readonly NameAttribute[],
  issuer: readonly NameAttribute[] = [],
): CertificateName {
  const cn = attributes.find((attribute) => attribute.name === "CN")?.value ?? "";
  const dn = attributes.map((attribute) => `${attribute.name}=${attribute.value}`).join(", ");
  return { cn, dn, selfIssued: selfIssued(issuer, attributes) };
}

export function certificateLabel(
  sha: string,
  mode: NameMode,
  name: CertificateName | undefined,
): string {
  if (name === undefined) return sha.slice(0, 16);
  if (mode === "cn") return name.cn !== "" ? name.cn : name.dn !== "" ? name.dn : sha.slice(0, 16);
  return name.dn !== "" ? name.dn : name.cn !== "" ? name.cn : sha.slice(0, 16);
}

/** A blank query matches every certificate. A name that is still unread matches the hash only. */
export function matchesQuery(
  sha: string,
  name: CertificateName | undefined,
  query: string,
): boolean {
  const needle = query.trim().toLowerCase();
  if (needle === "") return true;
  if (sha.toLowerCase().includes(needle)) return true;
  if (name === undefined) return false;
  return name.cn.toLowerCase().includes(needle) || name.dn.toLowerCase().includes(needle);
}

export function branchMatches(
  node: TreeNode,
  query: string,
  names: ReadonlyMap<string, CertificateName>,
): boolean {
  if (node.certificates.some((sha) => matchesQuery(sha, names.get(sha), query))) return true;
  return node.children.some((edge) => branchMatches(edge.node, query, names));
}

export function matchingCertificates(
  nodes: readonly TreeNode[],
  query: string,
  names: ReadonlyMap<string, CertificateName>,
): number {
  let count = 0;
  for (const node of nodes) {
    if (!branchMatches(node, query, names)) continue;
    count += node.certificates.filter((sha) => matchesQuery(sha, names.get(sha), query)).length;
    count += matchingCertificates(
      node.children.map((edge) => edge.node),
      query,
      names,
    );
  }
  return count;
}

export function countCertificates(nodes: readonly TreeNode[]): number {
  let count = 0;
  for (const node of nodes) {
    count += node.certificates.length;
    for (const edge of node.children) count += countCertificates([edge.node]);
  }
  return count;
}

/** Roots of a `certledger.ca-tree/1` document, or null when the value is not one. */
export function readRoots(document: unknown): TreeNode[] | null {
  if (typeof document !== "object" || document === null) return null;
  if (!("schema" in document) || document.schema !== "certledger.ca-tree/1") return null;
  if (!("roots" in document) || !Array.isArray(document.roots)) return null;
  const roots: TreeNode[] = [];
  for (const root of document.roots) {
    const node = readNode(root);
    if (node === null) return null;
    roots.push(node);
  }
  return roots;
}

function readNode(value: unknown): TreeNode | null {
  if (typeof value !== "object" || value === null) return null;
  if (!("spki_sha256" in value) || typeof value.spki_sha256 !== "string") return null;
  if (!("certificates" in value) || !Array.isArray(value.certificates)) return null;
  const certificates: string[] = [];
  for (const sha of value.certificates) {
    if (typeof sha !== "string") return null;
    certificates.push(sha);
  }
  if (!("children" in value) || !Array.isArray(value.children)) return null;
  let rootLogs: { sha256: string; logs: number }[] | undefined;
  if ("root_logs" in value && value.root_logs !== undefined) {
    if (!Array.isArray(value.root_logs)) return null;
    rootLogs = [];
    for (const item of value.root_logs) {
      if (typeof item !== "object" || item === null) return null;
      if (!("sha256" in item) || typeof item.sha256 !== "string") return null;
      if (!("logs" in item) || typeof item.logs !== "number") return null;
      rootLogs.push({ sha256: item.sha256, logs: item.logs });
    }
  }
  const children: TreeEdge[] = [];
  for (const edge of value.children) {
    if (typeof edge !== "object" || edge === null) return null;
    if (!("kind" in edge) || typeof edge.kind !== "string") return null;
    if (!("node" in edge)) return null;
    const node = readNode(edge.node);
    if (node === null) return null;
    children.push({ kind: edge.kind, node });
  }
  return {
    spki_sha256: value.spki_sha256,
    certificates,
    children,
    ...(rootLogs === undefined ? {} : { root_logs: rootLogs }),
  };
}
