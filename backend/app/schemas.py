"""Single source of truth for everything the API returns.

The first half mirrors `analyzer/src/model.rs` — change both together, then run
`python3 scripts/check_analyzer.py`. The second half is the API layer the frontend and the
report consume.
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal

from pydantic import BaseModel, Field as F

Severity = Literal["critical", "high", "medium", "low", "info"]
Confidence = Literal["confirmed", "likely", "needs_review"]
Origin = Literal["static", "ai"]
DataSource = Literal["static", "static_ai", "mock"]

SEVERITY_RANK: dict[str, int] = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


# ---------------------------------------------------------------- analyzer mirror


class SynField(BaseModel):
    name: str
    ty: str


class Constraint(BaseModel):
    key: str
    value: str | None = None
    raw: str = ""


class AccountEntry(BaseModel):
    name: str
    line: int
    ty_raw: str
    kind: str
    inner_ty: str | None = None
    is_signer_type: bool = False
    is_mut: bool = False
    is_init: bool = False
    has_account_attr: bool = False
    constraints: list[Constraint] = []

    def constraint(self, key: str) -> Constraint | None:
        return next((c for c in self.constraints if c.key == key), None)


class AccountsStruct(BaseModel):
    name: str
    file: str
    line: int
    accounts: list[AccountEntry] = []


class StateAccount(BaseModel):
    name: str
    file: str
    line: int
    fields: list[SynField] = []


class ProgramInfo(BaseModel):
    name: str
    file: str
    line: int
    program_id: str | None = None
    instructions: list[str] = []


class Call(BaseModel):
    callee: str
    line: int
    is_cpi: bool = False


class MacroUse(BaseModel):
    name: str
    line: int
    raw: str = ""


class Function(BaseModel):
    name: str
    file: str
    line: int
    end_line: int
    module_path: str = ""
    impl_type: str | None = None
    is_instruction: bool = False
    program: str | None = None
    ctx_type: str | None = None
    params: list[SynField] = []
    return_ty: str | None = None
    calls: list[Call] = []
    macros: list[MacroUse] = []
    account_reads: list[str] = []


class CrateInfo(BaseModel):
    name: str
    manifest: str
    src_dir: str
    is_anchor: bool = False


class ParseError(BaseModel):
    file: str
    message: str


class Finding(BaseModel):
    """A security finding. `code_evidence` is never empty — see CLAUDE.md Critical Rule 2."""

    id: str
    rule_id: str
    title: str
    severity: Severity
    confidence: Confidence
    origin: Origin = "static"
    file: str
    line: int
    function: str | None = None
    account: str | None = None
    code_evidence: str
    description: str
    impact: str
    recommendation: str
    detection_method: str
    node_ids: list[str] = []
    cwe: str | None = None


class StaticAnalysis(BaseModel):
    """Raw output of `tf-analyzer`."""

    schema_version: int
    root: str
    is_anchor_workspace: bool = False
    crates: list[CrateInfo] = []
    programs: list[ProgramInfo] = []
    state_accounts: list[StateAccount] = []
    accounts_structs: list[AccountsStruct] = []
    functions: list[Function] = []
    findings: list[Finding] = []
    parse_errors: list[ParseError] = []


# ---------------------------------------------------------------- graph

NodeType = Literal[
    "Program", "Instruction", "Function", "Account", "PDA", "Authority",
    "CPI", "TokenAccount", "State", "Asset", "SecurityFinding", "Threat",
]
EdgeType = Literal[
    "CALLS", "USES", "DERIVES", "OWNS", "CONTROLS", "INVOKES",
    "READS", "WRITES", "ASSOCIATED_WITH", "VULNERABLE_TO", "ATTACK_STEP",
]


class GraphNode(BaseModel):
    id: str
    type: NodeType
    label: str
    file: str | None = None
    line: int | None = None
    origin: Origin = "static"
    risk: Severity | None = None
    finding_ids: list[str] = []
    meta: dict = {}


class GraphEdge(BaseModel):
    id: str
    source: str
    target: str
    type: EdgeType
    origin: Origin = "static"
    label: str | None = None
    meta: dict = {}


class SecurityGraph(BaseModel):
    nodes: list[GraphNode] = []
    edges: list[GraphEdge] = []


# ---------------------------------------------------------------- AI layer


class Threat(BaseModel):
    """STRIDE threat. `node_ids` must already exist in the static graph."""

    id: str
    category: Literal[
        "Spoofing", "Tampering", "Repudiation",
        "InformationDisclosure", "DenialOfService", "ElevationOfPrivilege",
    ]
    title: str
    description: str
    severity: Severity
    node_ids: list[str] = []
    finding_ids: list[str] = []


class AttackPath(BaseModel):
    id: str
    title: str
    description: str
    severity: Severity
    steps: list[str] = []
    node_ids: list[str] = []
    finding_ids: list[str] = []


class Observation(BaseModel):
    """Something the AI read in the source that the static rules do not cover.

    Deliberately NOT a `Finding`. A Finding is produced by a rule with a suppression condition
    that was tested against audited repositories; an Observation is a model reading code. They
    are counted, rendered and reported separately so the static finding count keeps meaning
    what it says (CLAUDE.md Critical Rule 4).

    `quote` is the anchor: `validate.py` drops any observation whose quote is not literally
    present in the analysed source, which is a stronger check than an id lookup because the
    model cannot satisfy it by guessing an identifier.
    """

    id: str
    title: str
    category: str  # free text: "arithmetic", "reinitialization", "business-logic", …
    severity: Severity
    confidence: Confidence = "needs_review"
    origin: Origin = "ai"
    file: str = ""
    instruction: str | None = None
    quote: str
    description: str
    recommendation: str = ""


class RiskSummary(BaseModel):
    overall: Severity
    rationale: str
    top_risks: list[str] = []


class ThreatModel(BaseModel):
    provider: str
    is_mock: bool = True
    architecture_summary: str = ""
    threats: list[Threat] = []
    attack_paths: list[AttackPath] = []
    observations: list[Observation] = []
    risk: RiskSummary | None = None
    dropped: list[str] = []  # references the validator rejected; kept for transparency


# ---------------------------------------------------------------- result


class RepoInfo(BaseModel):
    url: str
    name: str
    ref: str | None = None
    commit: str | None = None
    files_analyzed: int = 0
    files_excluded: list[str] = []


class Stats(BaseModel):
    programs: int = 0
    instructions: int = 0
    accounts: int = 0
    functions: int = 0
    nodes: int = 0
    edges: int = 0
    findings_by_severity: dict[str, int] = {}
    findings_by_confidence: dict[str, int] = {}
    duration_ms: int = 0


class AnalysisResult(BaseModel):
    """Everything the dashboard, the graph and the PDF render from."""

    analysis_id: str
    status: Literal["queued", "running", "done", "error"] = "queued"
    created_at: datetime = F(default_factory=lambda: datetime.now(timezone.utc))
    data_source: DataSource = "static"
    repo: RepoInfo
    error: str | None = None
    # Set when the static analysis succeeded but threat modelling did not. The findings stay
    # valid; only the AI layer is missing, and the UI says so instead of pretending.
    ai_error: str | None = None
    programs: list[ProgramInfo] = []
    findings: list[Finding] = []
    graph: SecurityGraph = SecurityGraph()
    threat_model: ThreatModel | None = None
    static_analysis: StaticAnalysis | None = None
    stats: Stats = Stats()


class AnalyzeRequest(BaseModel):
    repo_url: str
    use_ai: bool = True


class AnalysisSummary(BaseModel):
    analysis_id: str
    status: str
    repo_url: str
    created_at: datetime
    findings: int = 0
    data_source: DataSource = "static"
