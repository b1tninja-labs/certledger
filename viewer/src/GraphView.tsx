import { useMemo, useState } from "react";

import { layoutGraph, NODE_HEIGHT, NODE_WIDTH, type GraphBox, type GraphLink } from "./graph.ts";
import { certificateLabel, type CertificateName, type NameMode, type TreeNode } from "./tree.ts";

export interface GraphViewProps {
  roots: readonly TreeNode[];
  names: ReadonlyMap<string, CertificateName>;
  mode: NameMode;
  expanded: ReadonlySet<string>;
  selected: string | null;
  onOpen: (sha: string) => void;
  onToggle: (spki: string) => void;
}

/** The stored chains as boxes and edges. Choosing a box decodes that certificate. */
export function GraphView(props: GraphViewProps) {
  const [scale, setScale] = useState(1);
  const layout = useMemo(
    () => layoutGraph(props.roots, props.expanded, (node) => nodeLabel(node, props.mode, props.names)),
    [props.roots, props.expanded, props.mode, props.names],
  );
  const byId = new Map(layout.nodes.map((node) => [node.id, node]));
  const pad = 24;
  const width = (layout.width + pad * 2) * scale;
  const height = (layout.height + pad * 2) * scale;
  return (
    <div className="graph">
      <div className="modes" role="group" aria-label="Graph size">
        <button type="button" onClick={() => setScale((value) => Math.max(0.5, round(value - 0.25)))}>
          Smaller
        </button>
        <button type="button" onClick={() => setScale((value) => Math.min(2, round(value + 0.25)))}>
          Larger
        </button>
      </div>
      <svg
        className="graph-canvas"
        width={width}
        height={height}
        viewBox={`0 0 ${layout.width + pad * 2} ${layout.height + pad * 2}`}
        role="group"
        aria-label="CA graph"
      >
        <g transform={`translate(${pad} ${pad})`}>
          {layout.edges.map((edge) => (
            <Edge key={edge.id} edge={edge} nodes={byId} />
          ))}
          {layout.nodes.map((node) => (
            <NodeBox
              key={node.id}
              node={node}
              selected={props.selected === node.sha}
              onOpen={props.onOpen}
              onToggle={props.onToggle}
            />
          ))}
        </g>
      </svg>
    </div>
  );
}

function Edge({ edge, nodes }: { edge: GraphLink; nodes: Map<string, GraphBox> }) {
  const from = nodes.get(edge.from);
  const to = nodes.get(edge.to);
  if (from === undefined || to === undefined) return null;
  const x1 = from.x + NODE_WIDTH;
  const y1 = from.y + NODE_HEIGHT / 2;
  const x2 = to.x;
  const y2 = to.y + NODE_HEIGHT / 2;
  const mid = (x1 + x2) / 2;
  return (
    <path
      d={`M ${x1} ${y1} C ${mid} ${y1}, ${mid} ${y2}, ${x2} ${y2}`}
      fill="none"
      stroke="#8a8175"
      strokeWidth={1.25}
    >
      <title>{edge.kind}</title>
    </path>
  );
}

function NodeBox({
  node,
  selected,
  onOpen,
  onToggle,
}: {
  node: GraphBox;
  selected: boolean;
  onOpen: (sha: string) => void;
  onToggle: (spki: string) => void;
}) {
  const label = node.label.length > 22 ? `${node.label.slice(0, 21)}…` : node.label;
  return (
    <g transform={`translate(${node.x} ${node.y})`}>
      <a
        className="graph-node"
        href={node.sha === "" ? "#tree-app" : `/cas/cert/${node.sha}`}
        onClick={(event) => {
          event.preventDefault();
          event.stopPropagation();
          if (node.sha !== "") onOpen(node.sha);
        }}
      >
        <rect
          width={NODE_WIDTH}
          height={NODE_HEIGHT}
          rx={2}
          fill={selected ? "#1c1915" : "#fffcf7"}
          stroke="#1c1915"
          strokeWidth={selected ? 2 : 1}
        />
        <text
          x={12}
          y={NODE_HEIGHT / 2}
          dominantBaseline="middle"
          fill={selected ? "#f3efe4" : "#1c1915"}
          fontSize={13}
          fontFamily="Georgia, Palatino, serif"
        >
          {label}
        </text>
        <title>{node.label}</title>
      </a>
      {node.childCount > 0 ? (
        <g
          className="graph-toggle"
          role="button"
          tabIndex={0}
          transform={`translate(${NODE_WIDTH - 16} ${NODE_HEIGHT / 2})`}
          onClick={(event) => {
            event.preventDefault();
            event.stopPropagation();
            onToggle(node.spki);
          }}
          onKeyDown={(event) => {
            if (event.key !== "Enter" && event.key !== " ") return;
            event.preventDefault();
            onToggle(node.spki);
          }}
        >
          <circle r={11} fill="#1c1915" />
          <text
            textAnchor="middle"
            dominantBaseline="middle"
            fill="#f3efe4"
            fontSize={11}
            fontFamily="ui-monospace, Consolas, monospace"
          >
            {node.expanded ? "–" : String(node.childCount)}
          </text>
          <title>{node.expanded ? "Close the certificates under this one" : "Open the certificates under this one"}</title>
        </g>
      ) : null}
    </g>
  );
}

function nodeLabel(
  node: TreeNode,
  mode: NameMode,
  names: ReadonlyMap<string, CertificateName>,
): string {
  const sha = node.certificates[0] ?? node.spki_sha256;
  const label = certificateLabel(sha, mode, names.get(sha));
  if (node.certificates.length < 2) return label;
  return `${label} · ${node.certificates.length}`;
}

function round(value: number): number {
  return Math.round(value * 100) / 100;
}
