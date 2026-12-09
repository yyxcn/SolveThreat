import type { GraphEdge, GraphNode, NodeType, Severity } from "@/lib/types";
import { SEVERITY_RANK } from "@/lib/types";

/** Columns read left to right as the trust chain: who calls, what it touches, what is wrong. */
const COLUMNS: NodeType[][] = [
  ["Program"],
  ["Instruction", "Function"],
  ["Authority", "PDA", "Account", "TokenAccount", "Asset"],
  ["State", "CPI"],
  ["SecurityFinding", "Threat"],
];

const COL_X = [0, 320, 660, 1010, 1340];
const ROW_H = 78;

export interface Positioned {
  node: GraphNode;
  x: number;
  y: number;
}

/**
 * Layered layout computed here rather than with a layout library: the columns are fixed by
 * node type, so the only real work is ordering rows to keep a parent near its children.
 */
export function layout(nodes: GraphNode[], edges: GraphEdge[]): Positioned[] {
  const colOf = new Map<string, number>();
  for (const n of nodes) {
    const i = COLUMNS.findIndex((types) => types.includes(n.type));
    colOf.set(n.id, i < 0 ? COLUMNS.length - 1 : i);
  }

  const parents = new Map<string, string[]>();
  const addParent = (child: string, parent: string) => {
    const list = parents.get(child);
    if (list) list.push(parent);
    else parents.set(child, [parent]);
  };
  for (const e of edges) {
    const sc = colOf.get(e.source) ?? 0;
    const tc = colOf.get(e.target) ?? 0;
    if (tc > sc) addParent(e.target, e.source);
    else if (sc > tc) addParent(e.source, e.target);
  }

  const order = new Map<string, number>();
  const out: Positioned[] = [];

  COLUMNS.forEach((_, col) => {
    const inCol = nodes.filter((n) => colOf.get(n.id) === col);
    inCol.sort((a, b) => sortKey(a, parents, order) - sortKey(b, parents, order) || a.label.localeCompare(b.label));
    inCol.forEach((n, i) => {
      order.set(n.id, i);
      out.push({ node: n, x: COL_X[col] ?? COL_X.at(-1)!, y: i * ROW_H });
    });
  });

  // Centre each column vertically so the graph reads as one object rather than a ragged grid.
  const tallest = Math.max(...COLUMNS.map((_, c) => out.filter((p) => p.x === COL_X[c]).length), 1);
  for (const c of COL_X) {
    const col = out.filter((p) => p.x === c);
    const shift = ((tallest - col.length) * ROW_H) / 2;
    col.forEach((p) => (p.y += shift));
  }
  return out;
}

function sortKey(n: GraphNode, parents: Map<string, string[]>, order: Map<string, number>): number {
  if (n.type === "SecurityFinding") return SEVERITY_RANK[(n.risk ?? "info") as Severity];
  const ps = parents.get(n.id) ?? [];
  const known = ps.map((p) => order.get(p)).filter((v): v is number => v !== undefined);
  return known.length ? Math.min(...known) : 999;
}
