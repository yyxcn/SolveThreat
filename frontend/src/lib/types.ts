// Mirrors backend/app/schemas.py. Change both together.

export type Severity = "critical" | "high" | "medium" | "low" | "info";
export type Confidence = "confirmed" | "likely" | "needs_review";
export type Origin = "static" | "ai";
export type DataSource = "static" | "static_ai" | "mock";

export type NodeType =
  | "Program" | "Instruction" | "Function" | "Account" | "PDA" | "Authority"
  | "CPI" | "TokenAccount" | "State" | "Asset" | "SecurityFinding" | "Threat";

export type EdgeType =
  | "CALLS" | "USES" | "DERIVES" | "OWNS" | "CONTROLS" | "INVOKES"
  | "READS" | "WRITES" | "ASSOCIATED_WITH" | "VULNERABLE_TO" | "ATTACK_STEP";

export interface Finding {
  id: string;
  rule_id: string;
  title: string;
  severity: Severity;
  confidence: Confidence;
  origin: Origin;
  file: string;
  line: number;
  function: string | null;
  account: string | null;
  code_evidence: string;
  description: string;
  impact: string;
  recommendation: string;
  detection_method: string;
  node_ids: string[];
  cwe: string | null;
}

export interface GraphNode {
  id: string;
  type: NodeType;
  label: string;
  file: string | null;
  line: number | null;
  origin: Origin;
  risk: Severity | null;
  finding_ids: string[];
  meta: Record<string, unknown>;
}

export interface GraphEdge {
  id: string;
  source: string;
  target: string;
  type: EdgeType;
  origin: Origin;
  label: string | null;
  meta: Record<string, unknown>;
}

export interface SecurityGraph {
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface Threat {
  id: string;
  category: string;
  title: string;
  description: string;
  severity: Severity;
  node_ids: string[];
  finding_ids: string[];
}

export interface AttackPath {
  id: string;
  title: string;
  description: string;
  severity: Severity;
  steps: string[];
  node_ids: string[];
  finding_ids: string[];
}

/** A model reading source, not a rule firing. Never counted with `findings` — see
 *  CLAUDE.md Critical Rule 4. `quote` is verified against the analysed source server-side. */
export interface Observation {
  id: string;
  title: string;
  category: string;
  severity: Severity;
  confidence: Confidence;
  origin: Origin;
  file: string;
  instruction: string | null;
  quote: string;
  description: string;
  recommendation: string;
}

export interface ThreatModel {
  provider: string;
  is_mock: boolean;
  architecture_summary: string;
  threats: Threat[];
  attack_paths: AttackPath[];
  observations: Observation[];
  risk: { overall: Severity; rationale: string; top_risks: string[] } | null;
  dropped: string[];
}

export interface Stats {
  programs: number;
  instructions: number;
  accounts: number;
  functions: number;
  nodes: number;
  edges: number;
  findings_by_severity: Record<string, number>;
  findings_by_confidence: Record<string, number>;
  duration_ms: number;
}

export interface AnalysisResult {
  analysis_id: string;
  status: "queued" | "running" | "done" | "error";
  created_at: string;
  data_source: DataSource;
  repo: {
    url: string;
    name: string;
    ref: string | null;
    commit: string | null;
    files_analyzed: number;
    files_excluded: string[];
  };
  error: string | null;
  /** Static analysis succeeded but threat modelling did not. Findings are still valid. */
  ai_error: string | null;
  programs: { name: string; program_id: string | null; instructions: string[] }[];
  findings: Finding[];
  graph: SecurityGraph;
  threat_model: ThreatModel | null;
  stats: Stats;
}

export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0, high: 1, medium: 2, low: 3, info: 4,
};

export const SEVERITY_COLOR: Record<Severity, string> = {
  critical: "#f43f5e",
  high: "#fb923c",
  medium: "#facc15",
  low: "#38bdf8",
  info: "#a1a1aa",
};

export const NODE_COLOR: Record<NodeType, string> = {
  Program: "#a78bfa",
  Instruction: "#22d3ee",
  Function: "#64748b",
  Account: "#94a3b8",
  PDA: "#34d399",
  Authority: "#fbbf24",
  CPI: "#f472b6",
  TokenAccount: "#4ade80",
  State: "#818cf8",
  Asset: "#4ade80",
  SecurityFinding: "#f43f5e",
  Threat: "#fb7185",
};
