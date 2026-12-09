import type { AnalysisResult } from "./types";

const BASE = process.env.NEXT_PUBLIC_API ?? "http://localhost:8000";

async function json<T>(res: Response): Promise<T> {
  if (!res.ok) throw new Error(`${res.status} ${(await res.text()).slice(0, 300)}`);
  return res.json() as Promise<T>;
}

export async function startAnalysis(repoUrl: string): Promise<{ analysis_id: string }> {
  return json(
    await fetch(`${BASE}/api/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ repo_url: repoUrl, use_ai: true }),
    }),
  );
}

export async function getAnalysis(id: string): Promise<AnalysisResult> {
  return json(await fetch(`${BASE}/api/analysis/${id}`, { cache: "no-store" }));
}

export async function listSamples(): Promise<{ id: string; name: string }[]> {
  try {
    return await json(await fetch(`${BASE}/api/samples`, { cache: "no-store" }));
  } catch {
    return [];
  }
}

export function reportUrl(id: string, format: "pdf" | "html"): string {
  return `${BASE}/api/analysis/${id}/report.${format}`;
}

/** Streams the PDF through fetch so a 503 (no PDF renderer on the host) surfaces as a message
 *  instead of a blank tab. */
export async function downloadPdf(id: string, filename: string): Promise<void> {
  const res = await fetch(reportUrl(id, "pdf"));
  if (!res.ok) {
    const detail = await res.json().catch(() => ({ detail: res.statusText }));
    throw new Error(detail.detail ?? `HTTP ${res.status}`);
  }
  const url = URL.createObjectURL(await res.blob());
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

export async function health(): Promise<boolean> {
  try {
    const r = await fetch(`${BASE}/health`, { cache: "no-store" });
    return (await r.json()).ok === true;
  } catch {
    return false;
  }
}
