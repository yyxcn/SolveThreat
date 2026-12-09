"use client";

import {
  Background, BackgroundVariant, Controls, MarkerType, MiniMap, ReactFlow,
  type Edge, type Node,
} from "@xyflow/react";
import "@xyflow/react/dist/style.css";
import { Search } from "lucide-react";
import { useMemo, useState } from "react";
import type { NodeType, SecurityGraph, Severity } from "@/lib/types";
import { NODE_COLOR, SEVERITY_COLOR } from "@/lib/types";
import { NodeCard } from "./NodeCard";
import { layout } from "./layout";

const nodeTypes = { card: NodeCard };

const FILTERS: { label: string; types: NodeType[] }[] = [
  { label: "Programs", types: ["Program", "Instruction", "Function"] },
  { label: "Accounts", types: ["Account", "PDA", "Authority", "TokenAccount", "State", "Asset"] },
  { label: "CPI", types: ["CPI"] },
  { label: "Findings", types: ["SecurityFinding", "Threat"] },
];

export function GraphView({
  graph,
  selectedId,
  highlighted,
  onSelect,
}: {
  graph: SecurityGraph;
  selectedId: string | null;
  highlighted: Set<string>;
  onSelect: (id: string | null) => void;
}) {
  const [query, setQuery] = useState("");
  const [hidden, setHidden] = useState<Set<string>>(new Set());
  // A monorepo yields thousands of nodes. Opening on the at-risk subset keeps the first view
  // readable; the filter is one click away either direction.
  const [riskOnly, setRiskOnly] = useState(graph.nodes.length > 400);

  const visibleTypes = useMemo(() => {
    const all = new Set<string>(FILTERS.flatMap((f) => f.types));
    hidden.forEach((label) => FILTERS.find((f) => f.label === label)?.types.forEach((t) => all.delete(t)));
    return all;
  }, [hidden]);

  const { nodes, edges } = useMemo(() => {
    const shown = graph.nodes.filter(
      (n) => visibleTypes.has(n.type) && (!riskOnly || n.risk || n.type === "SecurityFinding"),
    );
    const shownIds = new Set(shown.map((n) => n.id));
    const visibleEdges = graph.edges.filter((e) => shownIds.has(e.source) && shownIds.has(e.target));

    // Neighbours of the selection stay lit; everything else dims. This is how a relationship
    // graph stays readable once it passes a few dozen nodes.
    const focus = new Set<string>(highlighted);
    if (selectedId) {
      focus.add(selectedId);
      visibleEdges.forEach((e) => {
        if (e.source === selectedId) focus.add(e.target);
        if (e.target === selectedId) focus.add(e.source);
      });
    }
    const q = query.trim().toLowerCase();
    const matches = (id: string) => {
      const n = graph.nodes.find((x) => x.id === id);
      return !q || (n ? n.label.toLowerCase().includes(q) || n.id.toLowerCase().includes(q) : false);
    };
    const dimmed = (id: string) =>
      (focus.size > 0 && !focus.has(id)) || (q.length > 0 && !matches(id));

    const positioned = layout(shown, visibleEdges);
    const rfNodes: Node[] = positioned.map(({ node, x, y }) => ({
      id: node.id,
      type: "card",
      position: { x, y },
      data: { node, dimmed: dimmed(node.id), selected: node.id === selectedId },
    }));

    const rfEdges: Edge[] = visibleEdges.map((e) => {
      const vulnerable = e.type === "VULNERABLE_TO";
      const lit = !dimmed(e.source) && !dimmed(e.target);
      const color = vulnerable ? SEVERITY_COLOR.critical : e.origin === "ai" ? "#d946ef" : "#3f3f46";
      return {
        id: e.id,
        source: e.source,
        target: e.target,
        label: lit ? e.label ?? e.type : undefined,
        animated: vulnerable && lit,
        style: { stroke: color, strokeWidth: lit ? 1.4 : 0.6, opacity: lit ? 1 : 0.12 },
        // Dashes separate what the analyzer proved from what the AI inferred.
        className: e.origin === "ai" ? "tf-ai-edge" : undefined,
        labelStyle: { fill: "#71717a", fontSize: 9 },
        labelBgStyle: { fill: "#0a0a0b" },
        markerEnd: { type: MarkerType.ArrowClosed, color, width: 12, height: 12 },
      };
    });
    return { nodes: rfNodes, edges: rfEdges };
  }, [graph, selectedId, highlighted, query, visibleTypes, riskOnly]);

  const toggle = (label: string) =>
    setHidden((h) => {
      const next = new Set(h);
      if (next.has(label)) next.delete(label);
      else next.add(label);
      return next;
    });

  return (
    <div className="relative h-full w-full bg-[#09090b]">
      <div className="absolute z-10 top-3 left-3 flex items-center gap-2 flex-wrap pr-3">
        <div className="flex items-center gap-1.5 bg-zinc-900/90 border border-zinc-800 rounded-md px-2 py-1.5 backdrop-blur">
          <Search size={13} className="text-zinc-500" />
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Search nodes…"
            aria-label="Search graph nodes"
            className="bg-transparent text-xs text-zinc-200 placeholder-zinc-600 outline-none w-40"
          />
        </div>
        {FILTERS.map((f) => (
          <button
            key={f.label}
            onClick={() => toggle(f.label)}
            aria-pressed={!hidden.has(f.label)}
            className={`text-[11px] px-2 py-1 rounded-md border transition-colors ${
              hidden.has(f.label)
                ? "border-zinc-800 text-zinc-600 bg-zinc-900/60"
                : "border-zinc-700 text-zinc-300 bg-zinc-800/80"
            }`}
          >
            {f.label}
          </button>
        ))}
        <button
          onClick={() => setRiskOnly((v) => !v)}
          aria-pressed={riskOnly}
          className={`text-[11px] px-2 py-1 rounded-md border transition-colors ${
            riskOnly
              ? "border-rose-700 text-rose-300 bg-rose-950/60"
              : "border-zinc-800 text-zinc-500 bg-zinc-900/60"
          }`}
        >
          At risk only
        </button>
      </div>

      <ReactFlow
        nodes={nodes}
        edges={edges}
        nodeTypes={nodeTypes}
        onNodeClick={(_, n) => onSelect(n.id === selectedId ? null : n.id)}
        onPaneClick={() => onSelect(null)}
        fitView
        fitViewOptions={{ padding: 0.15 }}
        minZoom={0.1}
        proOptions={{ hideAttribution: true }}
      >
        <Background variant={BackgroundVariant.Dots} gap={22} size={1} color="#1c1c1f" />
        <Controls className="!bg-zinc-900 !border-zinc-800 [&_button]:!bg-zinc-900 [&_button]:!border-zinc-800 [&_button]:!fill-zinc-400" />
        <MiniMap
          pannable
          zoomable
          className="!bg-zinc-950 !border !border-zinc-800"
          nodeColor={(n) => {
            const node = (n.data as { node: { type: NodeType; risk: Severity | null } }).node;
            return node.risk ? SEVERITY_COLOR[node.risk] : NODE_COLOR[node.type];
          }}
          maskColor="rgba(9,9,11,0.82)"
        />
      </ReactFlow>
    </div>
  );
}
