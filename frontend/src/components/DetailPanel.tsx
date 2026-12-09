"use client";

import { X } from "lucide-react";
import type { AnalysisResult, GraphNode, Severity } from "@/lib/types";
import { NODE_COLOR, SEVERITY_COLOR } from "@/lib/types";

export function DetailPanel({
  node, result, onClose, onFinding,
}: {
  node: GraphNode;
  result: AnalysisResult;
  onClose: () => void;
  onFinding: (id: string) => void;
}) {
  const findings = result.findings.filter((f) => node.finding_ids.includes(f.id));
  const edges = result.graph.edges.filter((e) => e.source === node.id || e.target === node.id);
  const byId = new Map(result.graph.nodes.map((n) => [n.id, n]));
  const constraints = (node.meta.constraints as string[] | undefined) ?? [];

  return (
    <aside className="absolute bottom-0 left-0 right-0 max-h-[46%] bg-zinc-950/97 border-t border-zinc-800 backdrop-blur overflow-y-auto">
      <div className="flex items-start gap-3 px-4 py-3 sticky top-0 bg-zinc-950/97 border-b border-zinc-900">
        <span
          className="text-[9px] font-semibold uppercase tracking-wider px-1.5 py-0.5 rounded mt-0.5"
          style={{ color: NODE_COLOR[node.type], background: `${NODE_COLOR[node.type]}1a` }}
        >
          {node.type}
        </span>
        <div className="min-w-0">
          <div className="text-sm text-zinc-100 font-medium">{node.label}</div>
          {node.file && (
            <div className="text-[10px] text-zinc-500 font-mono truncate">
              {node.file}{node.line ? `:${node.line}` : ""}
            </div>
          )}
        </div>
        <button onClick={onClose} aria-label="Close details" className="ml-auto text-zinc-500 hover:text-zinc-200">
          <X size={15} />
        </button>
      </div>

      <div className="grid md:grid-cols-3 gap-4 p-4">
        <section>
          <H>Properties</H>
          <dl className="text-[11px] space-y-1">
            {Object.entries(node.meta)
              .filter(([k, v]) => k !== "constraints" && k !== "fields" && v !== null && v !== "")
              .map(([k, v]) => (
                <div key={k} className="flex gap-2">
                  <dt className="text-zinc-600 w-24 shrink-0">{k}</dt>
                  <dd className="text-zinc-300 font-mono break-all">{String(v)}</dd>
                </div>
              ))}
          </dl>
          {constraints.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1">
              {constraints.map((c) => (
                <span key={c} className="text-[9.5px] font-mono px-1.5 py-0.5 rounded bg-emerald-950/50 border border-emerald-900/60 text-emerald-300">
                  {c}
                </span>
              ))}
            </div>
          )}
        </section>

        <section>
          <H>Relationships · {edges.length}</H>
          <ul className="text-[11px] space-y-1">
            {edges.slice(0, 14).map((e) => {
              const out = e.source === node.id;
              const other = byId.get(out ? e.target : e.source);
              return (
                <li key={e.id} className="flex items-center gap-1.5">
                  <span className="text-zinc-600">{out ? "→" : "←"}</span>
                  <span className="text-[9px] uppercase tracking-wide text-zinc-500 w-28 shrink-0">{e.type}</span>
                  <span className="text-zinc-300 truncate">{other?.label ?? "?"}</span>
                </li>
              );
            })}
          </ul>
        </section>

        <section>
          <H>Findings · {findings.length}</H>
          {findings.length === 0 && <p className="text-[11px] text-zinc-600">No findings on this node.</p>}
          <ul className="space-y-1">
            {findings.map((f) => (
              <li key={f.id}>
                <button
                  onClick={() => onFinding(f.id)}
                  className="text-left w-full text-[11px] px-2 py-1 rounded hover:bg-zinc-900 border border-transparent hover:border-zinc-800"
                >
                  <span
                    className="text-[9px] font-bold uppercase mr-1.5"
                    style={{ color: SEVERITY_COLOR[f.severity as Severity] }}
                  >
                    {f.severity}
                  </span>
                  <span className="text-zinc-300">{f.title}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>
      </div>
    </aside>
  );
}

function H({ children }: { children: React.ReactNode }) {
  return (
    <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold mb-1.5">{children}</h3>
  );
}
