"use client";

import {
  AlertTriangle, Download, ExternalLink, FlaskConical, GitBranch, Loader2, Play, ShieldCheck,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState } from "react";
import { DetailPanel } from "@/components/DetailPanel";
import { FindingsPanel } from "@/components/FindingsPanel";
import { GraphView } from "@/components/graph/GraphView";
import { downloadPdf, getAnalysis, listSamples, reportUrl, startAnalysis } from "@/lib/api";
import type { AnalysisResult, Finding } from "@/lib/types";
import { SEVERITY_COLOR } from "@/lib/types";

export default function Dashboard() {
  const [repoUrl, setRepoUrl] = useState("sample:vault-vulnerable");
  const [samples, setSamples] = useState<{ id: string; name: string }[]>([]);
  const [analysisId, setAnalysisId] = useState<string | null>(null);
  const [result, setResult] = useState<AnalysisResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [selectedNode, setSelectedNode] = useState<string | null>(null);
  const [openFinding, setOpenFinding] = useState<string | null>(null);
  const [tab, setTab] = useState<"findings" | "threats">("findings");

  useEffect(() => void listSamples().then(setSamples), []);

  // Poll until the background analysis settles.
  useEffect(() => {
    if (!analysisId) return;
    let alive = true;
    const tick = async () => {
      try {
        const r = await getAnalysis(analysisId);
        if (!alive) return;
        setResult(r);
        if (r.status === "done" || r.status === "error") {
          setBusy(false);
          if (r.error) setError(r.error);
          return;
        }
      } catch (e) {
        if (!alive) return;
        setError(String(e));
        setBusy(false);
        return;
      }
      setTimeout(tick, 700);
    };
    void tick();
    return () => {
      alive = false;
    };
  }, [analysisId]);

  const run = useCallback(async () => {
    setError(null);
    setResult(null);
    setSelectedNode(null);
    setOpenFinding(null);
    setBusy(true);
    try {
      const { analysis_id } = await startAnalysis(repoUrl);
      setAnalysisId(analysis_id);
    } catch (e) {
      setError(`Cannot reach the API. Is the backend running on :8000?  (${e})`);
      setBusy(false);
    }
  }, [repoUrl]);

  const findingById = useMemo(
    () => new Map(result?.findings.map((f) => [f.id, f]) ?? []),
    [result],
  );

  // Selecting a finding lights up exactly the nodes it cites — the finding/graph round trip.
  const highlighted = useMemo(() => {
    const f = openFinding ? findingById.get(openFinding) : null;
    return new Set<string>(f ? [...f.node_ids, f.id] : []);
  }, [openFinding, findingById]);

  const focusFinding = (f: Finding | null) => {
    setOpenFinding(f?.id ?? null);
    setSelectedNode(null);
    if (f) setTab("findings");
  };

  const node = result?.graph.nodes.find((n) => n.id === selectedNode) ?? null;
  // Before the first analysis the URL box is the whole product. Centring it beats hiding it
  // in a toolbar above an empty canvas.
  const landing = !result;

  return (
    <main className="h-screen flex flex-col bg-[#09090b] text-zinc-200">
      <header className={`shrink-0 bg-zinc-950 ${landing ? "" : "border-b border-zinc-800"}`}>
        {!landing && (
          <div className="flex items-center gap-3 px-4 h-14">
            <Wordmark size="sm" />

            <div className="flex items-center gap-2 ml-4 flex-1 max-w-2xl">
              <div className="flex items-center gap-2 flex-1 bg-zinc-900 border border-zinc-800 rounded-md px-2.5 h-9">
                <GitBranch size={14} className="text-zinc-500 shrink-0" />
                <input
                  value={repoUrl}
                  onChange={(e) => setRepoUrl(e.target.value)}
                  onKeyDown={(e) => e.key === "Enter" && !busy && run()}
                  placeholder="https://github.com/owner/repo"
                  aria-label="Repository URL"
                  className="bg-transparent text-xs outline-none flex-1 placeholder-zinc-600 font-mono"
                />
              </div>
              <button
                onClick={run}
                disabled={busy || !repoUrl}
                className="h-9 px-3.5 rounded-md bg-cyan-600 hover:bg-cyan-500 disabled:bg-zinc-800 disabled:text-zinc-600 text-white text-xs font-medium flex items-center gap-1.5 transition-colors"
              >
                {busy ? <Loader2 size={13} className="animate-spin" /> : <Play size={13} />}
                {busy ? "Analyzing" : "Analyze"}
              </button>
            </div>

            {samples.length > 0 && (
              <div className="flex items-center gap-1.5">
                <FlaskConical size={13} className="text-zinc-600" />
                {samples.map((s) => (
                  <button
                    key={s.id}
                    onClick={() => setRepoUrl(s.id)}
                    className="text-[11px] px-2 py-1 rounded border border-zinc-800 text-zinc-400 hover:text-zinc-100 hover:border-zinc-700"
                  >
                    {s.name}
                  </button>
                ))}
              </div>
            )}

            {result?.status === "done" && <Stats result={result} />}
            {result?.status === "done" && <ExportButtons result={result} />}
          </div>
        )}

        {result?.data_source === "mock" && (
          <div className="px-4 py-1 bg-amber-950/50 border-t border-amber-900/50 text-[11px] text-amber-300 flex items-center gap-1.5">
            <AlertTriangle size={12} />
            <strong>DEMO / MOCK DATA</strong>
            <span className="text-amber-400/70">
              Findings are real static analysis. The threat model and attack paths come from the
              mock AI provider — no language model was called.
            </span>
          </div>
        )}
        {result?.ai_error && (
          <div className="px-4 py-1 bg-amber-950/50 border-t border-amber-900/50 text-[11px] text-amber-300 flex items-center gap-1.5">
            <AlertTriangle size={12} />
            <strong>THREAT MODEL UNAVAILABLE</strong>
            <span className="text-amber-400/70">
              Static analysis succeeded and the findings below are real. The AI threat model
              failed: {result.ai_error}
            </span>
          </div>
        )}
        {error && (
          <div className="px-4 py-1.5 bg-rose-950/60 border-t border-rose-900/60 text-[11px] text-rose-300">
            {error}
          </div>
        )}
      </header>

      {landing ? (
        <Hero
          repoUrl={repoUrl}
          setRepoUrl={setRepoUrl}
          onRun={run}
          busy={busy}
          samples={samples}
        />
      ) : (
      <div className="flex-1 flex min-h-0">
        <div className="flex-1 relative min-w-0">
          {result?.graph.nodes.length ? (
            <GraphView
              graph={result.graph}
              selectedId={selectedNode}
              highlighted={highlighted}
              onSelect={(id) => {
                setSelectedNode(id);
                setOpenFinding(null);
              }}
            />
          ) : (
            <Empty busy={busy} status={result?.status} />
          )}
          {node && result && (
            <DetailPanel
              node={node}
              result={result}
              onClose={() => setSelectedNode(null)}
              onFinding={(id) => {
                setOpenFinding(id);
                setSelectedNode(null);
              }}
            />
          )}
        </div>

        {result && (
          <aside className="w-[380px] shrink-0 border-l border-zinc-800 bg-zinc-950 flex flex-col">
            <nav className="flex border-b border-zinc-800 shrink-0">
              {(["findings", "threats"] as const).map((t) => (
                <button
                  key={t}
                  onClick={() => setTab(t)}
                  aria-current={tab === t}
                  className={`flex-1 text-[11px] uppercase tracking-wider py-2 font-semibold transition-colors ${
                    tab === t
                      ? "text-cyan-400 border-b-2 border-cyan-500"
                      : "text-zinc-500 hover:text-zinc-300"
                  }`}
                >
                  {t === "findings" ? "Findings" : "Threat model"}
                </button>
              ))}
            </nav>
            {tab === "findings" ? (
              <FindingsPanel result={result} expandedId={openFinding} onExpand={focusFinding} />
            ) : (
              <ThreatPanel result={result} onHighlight={setOpenFinding} />
            )}
          </aside>
        )}
      </div>
      )}
    </main>
  );
}

function Wordmark({ size }: { size: "sm" | "lg" }) {
  const lg = size === "lg";
  return (
    <div className={`flex items-center ${lg ? "gap-3" : "gap-2"}`}>
      <ShieldCheck size={lg ? 34 : 19} className="text-cyan-400" />
      <span className={`font-semibold tracking-tight ${lg ? "text-[2.75rem] leading-none" : ""}`}>
        Solve<span className="text-cyan-400">Threat</span>
      </span>
    </div>
  );
}

function Hero({
  repoUrl, setRepoUrl, onRun, busy, samples,
}: {
  repoUrl: string;
  setRepoUrl: (v: string) => void;
  onRun: () => void;
  busy: boolean;
  samples: { id: string; name: string }[];
}) {
  return (
    <div className="flex-1 flex flex-col items-center justify-center px-6 pb-24">
      <Wordmark size="lg" />
      <p className="text-sm text-zinc-500 mt-3">
        Static analysis and threat modelling for Solana / Anchor programs
      </p>

      <div className="w-full max-w-2xl mt-9">
        <div className="flex items-center gap-3 h-14 pl-5 pr-2 rounded-full bg-zinc-900 border border-zinc-800 shadow-xl shadow-black/50 transition-colors focus-within:border-cyan-600/70">
          <GitBranch size={17} className="text-zinc-500 shrink-0" />
          <input
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            onKeyDown={(e) => e.key === "Enter" && !busy && onRun()}
            placeholder="https://github.com/owner/repo"
            aria-label="Repository URL"
            autoFocus
            className="bg-transparent text-sm outline-none flex-1 placeholder-zinc-600 font-mono min-w-0"
          />
          <button
            onClick={onRun}
            disabled={busy || !repoUrl}
            className="h-10 px-5 rounded-full bg-cyan-600 hover:bg-cyan-500 disabled:bg-zinc-800 disabled:text-zinc-600 text-white text-sm font-medium flex items-center gap-2 shrink-0 transition-colors"
          >
            {busy ? <Loader2 size={15} className="animate-spin" /> : <Play size={15} />}
            {busy ? "Analyzing" : "Analyze"}
          </button>
        </div>
      </div>

      {samples.length > 0 && (
        <div className="flex items-center gap-2 mt-5">
          <FlaskConical size={13} className="text-zinc-600" />
          {samples.map((s) => (
            <button
              key={s.id}
              onClick={() => setRepoUrl(s.id)}
              className="text-xs px-3 py-1.5 rounded-full border border-zinc-800 text-zinc-400 hover:text-zinc-100 hover:border-zinc-700 transition-colors"
            >
              {s.name}
            </button>
          ))}
        </div>
      )}

      <p className="text-xs text-zinc-600 mt-10 max-w-md text-center leading-relaxed">
        Paste a public GitHub repository, or pick a bundled sample. SolveThreat parses the Anchor
        AST, checks signer / owner / PDA / relationship / CPI validation, and maps the result onto
        an interactive security graph.
      </p>
    </div>
  );
}

function ExportButtons({ result }: { result: AnalysisResult }) {
  const [state, setState] = useState<"idle" | "working" | string>("idle");
  const name = `solvethreat-${result.repo.name}.pdf`;

  return (
    <div className="flex items-center gap-1.5 ml-3">
      <a
        href={reportUrl(result.analysis_id, "html")}
        target="_blank"
        rel="noreferrer"
        className="h-8 px-2.5 rounded-md border border-zinc-800 text-zinc-400 hover:text-zinc-100 hover:border-zinc-700 text-[11px] flex items-center gap-1.5"
        title="Open the report in a new tab (print to PDF from the browser)"
      >
        <ExternalLink size={12} /> Report
      </a>
      <button
        onClick={async () => {
          setState("working");
          try {
            await downloadPdf(result.analysis_id, name);
            setState("idle");
          } catch (e) {
            setState(String(e instanceof Error ? e.message : e));
          }
        }}
        disabled={state === "working"}
        className="h-8 px-2.5 rounded-md bg-zinc-800 hover:bg-zinc-700 disabled:opacity-50 text-zinc-100 text-[11px] flex items-center gap-1.5"
      >
        {state === "working" ? <Loader2 size={12} className="animate-spin" /> : <Download size={12} />}
        PDF
      </button>
      {state !== "idle" && state !== "working" && (
        <span className="text-[10px] text-amber-400 max-w-[220px] truncate" title={state}>
          {state}
        </span>
      )}
    </div>
  );
}

function Stats({ result }: { result: AnalysisResult }) {
  const s = result.stats;
  const items = [
    ["programs", s.programs],
    ["instructions", s.instructions],
    ["accounts", s.accounts],
    ["nodes", s.nodes],
  ] as const;
  return (
    <div className="ml-auto flex items-center gap-3.5 text-[11px]">
      {items.map(([k, v]) => (
        <span key={k} className="text-zinc-500">
          <span className="text-zinc-200 font-semibold">{v}</span> {k}
        </span>
      ))}
      <span className="text-zinc-600">{s.duration_ms} ms</span>
    </div>
  );
}

function ThreatPanel({
  result, onHighlight,
}: {
  result: AnalysisResult;
  onHighlight: (id: string | null) => void;
}) {
  const tm = result.threat_model;
  if (!tm) return <p className="p-4 text-xs text-zinc-500">No threat model was generated.</p>;
  return (
    <div className="overflow-y-auto p-4 space-y-4">
      <section>
        <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold mb-1">
          Architecture
        </h3>
        <p className="text-[11px] text-zinc-400 leading-relaxed">{tm.architecture_summary}</p>
      </section>

      {tm.risk && (
        <section>
          <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold mb-1">
            Overall risk
          </h3>
          <span
            className="text-[10px] font-bold uppercase px-1.5 py-0.5 rounded"
            style={{ color: SEVERITY_COLOR[tm.risk.overall], background: `${SEVERITY_COLOR[tm.risk.overall]}1a` }}
          >
            {tm.risk.overall}
          </span>
          <p className="text-[11px] text-zinc-400 mt-1">{tm.risk.rationale}</p>
        </section>
      )}

      <section>
        <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold mb-1.5">
          Attack paths · {tm.attack_paths.length}
        </h3>
        <ul className="space-y-2">
          {tm.attack_paths.map((p) => (
            <li key={p.id} className="border border-zinc-800 rounded p-2.5 bg-zinc-900/40">
              <div className="text-[11.5px] text-zinc-200 font-medium">{p.title}</div>
              <ol className="mt-1.5 space-y-0.5">
                {p.steps.map((s, i) => (
                  <li key={i} className="text-[10.5px] text-zinc-400 font-mono flex gap-1.5">
                    <span className="text-zinc-600">{i + 1}.</span>
                    {s}
                  </li>
                ))}
              </ol>
              <button
                onClick={() => onHighlight(p.finding_ids[0] ?? null)}
                className="mt-1.5 text-[10px] text-cyan-400 hover:text-cyan-300"
              >
                Show in graph →
              </button>
            </li>
          ))}
          {tm.attack_paths.length === 0 && (
            <li className="text-[11px] text-zinc-600">No multi-step path was derived.</li>
          )}
        </ul>
      </section>

      <section>
        <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold mb-1">
          Unconfirmed observations · {tm.observations.length}
        </h3>
        {/* Dashed border, like the graph's ai edges: this did not come from a rule. */}
        <p className="text-[10px] text-zinc-600 mb-1.5 leading-relaxed">
          Read from source by the model, outside the static rules. Not counted as findings.
        </p>
        <ul className="space-y-1.5">
          {tm.observations.map((o) => (
            <li key={o.id} className="border border-dashed border-zinc-700 rounded p-2.5 bg-zinc-900/20">
              <div className="flex gap-2 items-start">
                <span
                  className="text-[9px] font-bold uppercase px-1 py-0.5 rounded h-fit shrink-0"
                  style={{ color: SEVERITY_COLOR[o.severity], background: `${SEVERITY_COLOR[o.severity]}1a` }}
                >
                  {o.severity}
                </span>
                <div className="min-w-0">
                  <div className="text-[11.5px] text-zinc-200">{o.title}</div>
                  <div className="text-[10px] text-zinc-500 mt-0.5">
                    {o.category}
                    {o.instruction && ` · ${o.instruction}`}
                  </div>
                  <pre className="mt-1.5 text-[10px] font-mono text-zinc-400 bg-zinc-950 border border-zinc-800 rounded px-2 py-1 overflow-x-auto">
                    {o.quote.trim()}
                  </pre>
                  <p className="text-[10.5px] text-zinc-400 mt-1.5 leading-relaxed">{o.description}</p>
                </div>
              </div>
            </li>
          ))}
          {tm.observations.length === 0 && (
            <li className="text-[11px] text-zinc-600">Nothing outside the rules.</li>
          )}
        </ul>
      </section>

      <section>
        <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold mb-1.5">
          STRIDE · {tm.threats.length}
        </h3>
        <ul className="space-y-1">
          {tm.threats.map((t) => (
            <li key={t.id} className="text-[11px] flex gap-2">
              <span className="text-[9px] uppercase text-fuchsia-300 bg-fuchsia-950/40 px-1 py-0.5 rounded h-fit shrink-0">
                {t.category.slice(0, 12)}
              </span>
              <span className="text-zinc-400">{t.title}</span>
            </li>
          ))}
        </ul>
      </section>

      {tm.dropped.length > 0 && (
        <section>
          <h3 className="text-[10px] uppercase tracking-wider text-zinc-500 font-semibold mb-1">
            Rejected AI claims · {tm.dropped.length}
          </h3>
          <ul className="text-[10px] text-zinc-600 space-y-0.5 font-mono">
            {tm.dropped.map((d, i) => (
              <li key={i}>{d}</li>
            ))}
          </ul>
        </section>
      )}
    </div>
  );
}

// Only reachable once an analysis exists: the landing screen is `Hero`.
function Empty({ busy, status }: { busy: boolean; status?: string }) {
  return (
    <div className="h-full flex items-center justify-center">
      <div className="text-center max-w-md px-6">
        {busy ? (
          <>
            <Loader2 size={26} className="animate-spin text-cyan-500 mx-auto" />
            <p className="text-xs text-zinc-500 mt-3">
              {status === "running" ? "Parsing Rust AST and applying security rules…" : "Queued…"}
            </p>
          </>
        ) : (
          <>
            <ShieldCheck size={30} className="text-zinc-700 mx-auto" />
            <p className="text-xs text-zinc-600 mt-3">
              No graph was produced for this repository.
            </p>
          </>
        )}
      </div>
    </div>
  );
}
