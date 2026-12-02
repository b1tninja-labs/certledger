import { parseCertificate } from "asn1wire";
import { useEffect, useState } from "react";

import { nodesWithChildren } from "./graph.ts";
import { GraphView } from "./GraphView.tsx";
import {
  branchMatches,
  certificateName,
  countCertificates,
  matchingCertificates,
  readRoots,
  type CertificateName,
  type NameMode,
  type TreeNode,
} from "./tree.ts";

export interface TreeExplorerProps {
  selected: string | null;
  onOpen: (sha: string) => void;
}

const WORKERS = 6;

/**
 * The stored CA forest, drawn as a graph in this page.
 * Names come from decoding each certificate here. A hash is shown until that decode finishes.
 */
export function TreeExplorer({ selected, onOpen }: TreeExplorerProps) {
  const [roots, setRoots] = useState<TreeNode[] | null>(null);
  const [names, setNames] = useState<ReadonlyMap<string, CertificateName>>(new Map());
  const [read, setRead] = useState(0);
  const [total, setTotal] = useState(0);
  const [query, setQuery] = useState("");
  const [mode, setMode] = useState<NameMode>("cn");
  const [expanded, setExpanded] = useState<ReadonlySet<string>>(new Set());
  const [problem, setProblem] = useState<string | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    let live = true;
    void loadTree(controller.signal, {
      ready(next) {
        if (!live) return;
        setRoots(next);
        setExpanded(new Set(next.filter((node) => node.children.length > 0).map((node) => node.spki_sha256)));
        setTotal(countCertificates(next));
        const mount = document.getElementById("tree-app");
        if (mount !== null) mount.hidden = false;
      },
      named(sha, name) {
        if (!live) return;
        setNames((current) => {
          const next = new Map(current);
          next.set(sha, name);
          return next;
        });
        setRead((count) => count + 1);
      },
      failed(message) {
        if (live) setProblem(message);
      },
    });
    return () => {
      live = false;
      controller.abort();
    };
  }, []);

  if (problem !== null) return <p className="certificate-error">{problem}</p>;
  if (roots === null) return <p className="meta">Reading the stored tree.</p>;

  const visible = roots.filter((node) => branchMatches(node, query, names));
  const shown = matchingCertificates(roots, query, names);
  const drawn = visible.map((node) => prune(node, query, names));
  const open = query.trim() === "" ? expanded : new Set(nodesWithChildren(drawn));
  return (
    <div className="explorer">
      <div className="tree-tools">
        <label>
          Filter
          <input
            type="text"
            value={query}
            spellCheck={false}
            autoComplete="off"
            placeholder="Name or hash"
            onChange={(event) => setQuery(event.target.value)}
          />
        </label>
        <div className="modes" role="group" aria-label="Name shown in the list">
          <button type="button" aria-pressed={mode === "cn"} onClick={() => setMode("cn")}>
            Common name
          </button>
          <button type="button" aria-pressed={mode === "dn"} onClick={() => setMode("dn")}>
            Distinguished name
          </button>
        </div>
      </div>
      <p className="meta">
        {query.trim() === "" ? `${total} certificates` : `${shown} match`}
        {read < total ? `. Names read ${read} of ${total}.` : "."} A count opens the
        certificates under that one.
      </p>
      {roots.length === 0 ? (
        <p>This tree has no nodes.</p>
      ) : visible.length === 0 ? (
        <p>No certificate in this tree matches.</p>
      ) : (
        <GraphView
          roots={drawn}
          names={names}
          mode={mode}
          expanded={open}
          selected={selected}
          onOpen={onOpen}
          onToggle={(spki) => {
            setExpanded((current) => {
              const next = new Set(current);
              if (next.has(spki)) next.delete(spki);
              else next.add(spki);
              return next;
            });
          }}
        />
      )}
    </div>
  );
}

function prune(
  node: TreeNode,
  query: string,
  names: ReadonlyMap<string, CertificateName>,
): TreeNode {
  return {
    spki_sha256: node.spki_sha256,
    certificates: node.certificates,
    ...(node.root_logs === undefined ? {} : { root_logs: node.root_logs }),
    children: node.children
      .filter((edge) => branchMatches(edge.node, query, names))
      .map((edge) => ({ kind: edge.kind, node: prune(edge.node, query, names) })),
  };
}

interface LoadHooks {
  ready: (roots: TreeNode[]) => void;
  named: (sha: string, name: CertificateName) => void;
  failed: (message: string) => void;
}

async function loadTree(signal: AbortSignal, hooks: LoadHooks): Promise<void> {
  let document: unknown;
  try {
    const response = await fetch("/cas/tree", {
      headers: { Accept: "application/json" },
      signal,
    });
    if (!response.ok) {
      hooks.failed("The stored tree could not be read.");
      return;
    }
    document = await response.json();
  } catch (error) {
    if (error instanceof DOMException && error.name === "AbortError") return;
    hooks.failed("The stored tree could not be read.");
    return;
  }
  const roots = readRoots(document);
  if (roots === null) {
    hooks.failed("The stored tree could not be read.");
    return;
  }
  hooks.ready(roots);
  const shas = uniqueCertificates(roots);
  let cursor = 0;
  async function worker(): Promise<void> {
    for (;;) {
      const index = cursor;
      cursor += 1;
      const sha = shas[index];
      if (sha === undefined) return;
      try {
        const response = await fetch(`/cas/cert/${sha}`, {
          headers: { Accept: "application/pkix-cert" },
          signal,
        });
        if (!response.ok) continue;
        const der = new Uint8Array(await response.arrayBuffer());
        const parsed = parseCertificate(der);
        hooks.named(sha, certificateName(parsed.subject, parsed.issuer));
      } catch (error) {
        if (error instanceof DOMException && error.name === "AbortError") return;
      }
    }
  }
  await Promise.all(Array.from({ length: WORKERS }, () => worker()));
}

function uniqueCertificates(nodes: readonly TreeNode[]): string[] {
  const seen = new Set<string>();
  const shas: string[] = [];
  const visit = (node: TreeNode): void => {
    for (const sha of node.certificates) {
      if (seen.has(sha)) continue;
      seen.add(sha);
      shas.push(sha);
    }
    for (const edge of node.children) visit(edge.node);
  };
  for (const node of nodes) visit(node);
  return shas;
}
