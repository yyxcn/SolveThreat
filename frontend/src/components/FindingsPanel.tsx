"use client";

import { ChevronDown, ChevronRight, ShieldAlert } from "lucide-react";
import type { AnalysisResult, Finding, Severity } from "@/lib/types";
import { SEVERITY_COLOR } from "@/lib/types";

const CONFIDENCE_LABEL: Record<string, string> = {
  confirmed: "confirmed in code",
  likely: "likely",
  needs_review: "needs review",
};

export function FindingsPanel({
  result,
  expandedId,
  onExpand,
}: {
  result: AnalysisResult;
  expandedId: string | null;
  onExpand: (f: Finding | null) => void;
}) {
  const confirmed = result.findings.filter((f) => f.confidence === "confirmed");
  const review = result.findings.filter((f) => f.confidence !== "confirmed");

  return (
    <div className="flex flex-col h-full">
      <header className="px-4 py-3 border-b border-zinc-800 shrink-0">
        <div className="flex items-center gap-2">
          <ShieldAlert size={15} className="text-rose-400" />
          <h2 className="text-sm font-semibold text-zinc-100">Security Findings</h2>
          <span className="ml-auto text-xs text-zinc-500">{result.findings.length}</span>
        </div>
        <div className="flex gap-1.5 mt-2 flex-wrap">
          {(["critical", "high", "medium", "low"] as Severity[]).map((s) => {
            const n = result.stats.findings_by_severity[s] ?? 0;
            return (
              <span
                key={s}
                className="text-[10px] px-1.5 py-0.5 rounded border"
                style={{
                  color: n ? SEVERITY_COLOR[s] : "#52525b",
                  borderColor: n ? `${SEVERITY_COLOR[s]}44` : "#27272a",
                  background: n ? `${SEVERITY_COLOR[s]}0f` : "transparent",
                }}
              >
                {s} {n}
              </span>
            );
          })}
        </div>
      </header>

      <div className="overflow-y-auto flex-1">
        {result.findings.length === 0 && result.status === "done" && (
          <p className="p-4 text-xs text-zinc-500">
            No findings. The rule engine checked signer, owner, PDA, account-relationship and CPI
            validation against every instruction.
          </p>
        )}
        <Group title="Confirmed in code" items={confirmed} expandedId={expandedId} onExpand={onExpand} />
        {review.length > 0 && (
          <Group
            title="Needs review"
            hint="Heuristic matches — confirm against the program's intent before acting."
            items={review}
            expandedId={expandedId}
            onExpand={onExpand}
          />
        )}
      </div>
    </div>
  );
}

function Group({
  title, hint, items, expandedId, onExpand,
}: {
  title: string;
  hint?: string;
  items: Finding[];
  expandedId: string | null;
  onExpand: (f: Finding | null) => void;
}) {
  if (items.length === 0) return null;
  return (
    <section>
      <div className="px-4 pt-3 pb-1">
        <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold">
          {title} · {items.length}
        </h3>
        {hint && <p className="text-[10px] text-zinc-600 mt-0.5">{hint}</p>}
      </div>
      <ul>
        {items.map((f) => (
          <FindingRow key={f.id} f={f} open={expandedId === f.id} onExpand={onExpand} />
        ))}
      </ul>
    </section>
  );
}

function FindingRow({
  f, open, onExpand,
}: {
  f: Finding;
  open: boolean;
  onExpand: (f: Finding | null) => void;
}) {
  const color = SEVERITY_COLOR[f.severity];
  return (
    <li className="border-b border-zinc-900">
      <button
        onClick={() => onExpand(open ? null : f)}
        aria-expanded={open}
        className="w-full text-left px-4 py-2.5 hover:bg-zinc-900/60 transition-colors"
      >
        <div className="flex items-start gap-2">
          {open ? (
            <ChevronDown size={13} className="text-zinc-500 mt-0.5 shrink-0" />
          ) : (
            <ChevronRight size={13} className="text-zinc-600 mt-0.5 shrink-0" />
          )}
          <span
            className="text-[9px] font-bold uppercase px-1.5 py-0.5 rounded mt-0.5 shrink-0"
            style={{ color, background: `${color}1a` }}
          >
            {f.severity}
          </span>
          <div className="min-w-0">
            <div className="text-xs text-zinc-200 leading-snug">{f.title}</div>
            <div className="text-[10px] text-zinc-500 mt-0.5 font-mono truncate">
              {f.rule_id} · {f.account ?? f.function} · {f.file.split("/").pop()}:{f.line}
            </div>
          </div>
        </div>
      </button>

      {open && (
        <div className="px-4 pb-3 pl-[42px] space-y-2.5">
          <pre className="text-[10.5px] leading-relaxed bg-black/60 border border-zinc-800 rounded p-2 overflow-x-auto text-zinc-300">
            <code>{f.code_evidence}</code>
          </pre>
          <Field label="Why">{f.description}</Field>
          <Field label="Impact">{f.impact}</Field>
          <Field label="Fix">{f.recommendation}</Field>
          <div className="flex gap-2 flex-wrap text-[9.5px] text-zinc-600 pt-0.5">
            <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800">
              {CONFIDENCE_LABEL[f.confidence]}
            </span>
            {f.cwe && (
              <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800">{f.cwe}</span>
            )}
            <span className="px-1.5 py-0.5 rounded bg-zinc-900 border border-zinc-800 font-mono">
              {f.detection_method}
            </span>
          </div>
        </div>
      )}
    </li>
  );
}

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div>
      <div className="text-[9px] uppercase tracking-wider text-zinc-600 font-semibold">{label}</div>
      <p className="text-[11px] text-zinc-400 leading-relaxed">{children}</p>
    </div>
  );
}
