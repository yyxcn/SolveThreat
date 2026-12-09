"""Build the security knowledge graph from static analysis output.

Every node and edge here is `origin="static"` — each one traces to a line of real code.
The AI layer may add edges on top, but it may never add nodes (CLAUDE.md Critical Rule 5).
"""

from __future__ import annotations

import re
from collections import defaultdict

from .schemas import (
    SEVERITY_RANK,
    AccountEntry,
    AccountsStruct,
    Finding,
    GraphEdge,
    GraphNode,
    SecurityGraph,
    StaticAnalysis,
)

# Calls that say nothing about program structure. They stay in the analyzer JSON as evidence.
NOISE_CALLS = {
    "Ok", "Err", "Some", "None", "clone", "to_account_info", "key", "unwrap", "expect",
    "ok_or", "ok_or_else", "into", "as_ref", "as_mut", "iter", "collect", "len", "push",
    "format", "to_string", "to_vec", "checked_add", "checked_sub", "checked_mul",
    "checked_div", "saturating_sub", "saturating_add", "min", "max", "abs", "unwrap_or",
    "borrow", "borrow_mut", "try_into", "from", "new", "default", "is_empty", "contains",
}

AUTHORITY_WORDS = ("authority", "admin", "owner", "creator", "manager", "governance", "payer")

# shortcut: caps the graph so a huge monorepo cannot freeze the browser.
# Upgrade to per-program subgraphs with lazy expansion when a real repo exceeds this.
MAX_NODES = 1500


def build(sa: StaticAnalysis) -> SecurityGraph:
    g = _Builder(sa)
    g.run()
    return SecurityGraph(nodes=list(g.nodes.values()), edges=g.edges)


def canonical(node_id: str) -> str:
    """`pda:`/`auth:` ids name the same node as `acct:` — see docs/graph-schema.md."""
    for prefix in ("pda:", "auth:"):
        if node_id.startswith(prefix):
            return "acct:" + node_id[len(prefix):]
    return node_id


def crate_of(sa: StaticAnalysis, file: str) -> str:
    """The crate a repo-relative file belongs to — the longest matching `src/` prefix."""
    best = ""
    for c in sa.crates:
        if file.startswith(c.src_dir) and len(c.src_dir) > len(best):
            best = c.src_dir
    return best


class _Builder:
    def __init__(self, sa: StaticAnalysis) -> None:
        self.sa = sa
        # Nodes a finding points at must survive the cap, whatever else is dropped — the cap
        # exists to protect the browser, not to silently delete the evidence.
        self.required = {canonical(n) for f in sa.findings for n in f.node_ids}
        self.required |= {f.id for f in sa.findings}
        self.nodes: dict[str, GraphNode] = {}
        self.edges: list[GraphEdge] = []
        self.alias: dict[str, str] = {}
        self.state_by_crate: dict[tuple[str, str], str] = {}
        self.fn_by_crate: dict[tuple[str, str], str] = {}
        self.account_node: dict[tuple[str, str], str] = {}  # (struct file, "Struct.field")

    # -- node/edge primitives -------------------------------------------------

    def node(self, node_id: str, **kw) -> str:
        if node_id in self.nodes:
            return node_id
        if len(self.nodes) < MAX_NODES or node_id in self.required:
            self.nodes[node_id] = GraphNode(id=node_id, **kw)
        return node_id

    def edge(self, source: str, target: str, type_: str, label: str | None = None, **meta) -> None:
        if source not in self.nodes or target not in self.nodes or source == target:
            return
        edge_id = f"{source}|{type_}|{target}"
        if any(e.id == edge_id for e in self.edges):
            return
        self.edges.append(
            GraphEdge(id=edge_id, source=source, target=target, type=type_, label=label, meta=meta)
        )

    # -- pipeline -------------------------------------------------------------

    def run(self) -> None:
        self.add_programs()
        self.add_state()
        self.add_accounts()
        self.add_functions()
        self.add_calls()
        self.add_cpi()
        self.add_findings()
        self.propagate_risk()

    def add_programs(self) -> None:
        for p in self.sa.programs:
            pid = self.node(
                f"prog:{p.name}", type="Program", label=p.name, file=p.file, line=p.line,
                meta={"program_id": p.program_id, "instructions": len(p.instructions)},
            )
            for ix in p.instructions:
                self.edge(pid, self.node(
                    f"ix:{p.name}::{ix}", type="Instruction", label=ix, file=p.file,
                ), "OWNS")

    def add_state(self) -> None:
        for s in self.sa.state_accounts:
            key = (crate_of(self.sa, s.file), s.name)
            self.state_by_crate[key] = self.node(
                f"state:{s.file}::{s.name}", type="State", label=s.name, file=s.file, line=s.line,
                meta={"fields": [f.model_dump() for f in s.fields]},
            )

    def add_functions(self) -> None:
        for f in self.sa.functions:
            crate = crate_of(self.sa, f.file)
            if f.is_instruction and f.program:
                nid = self.node(
                    f"ix:{f.program}::{f.name}", type="Instruction", label=f.name,
                    file=f.file, line=f.line,
                )
                # node() returns the id even when the cap refused it, so check before indexing.
                if (existing := self.nodes.get(nid)) is not None:
                    existing.line = f.line
                    existing.meta |= {"ctx_type": f.ctx_type, "params": len(f.params)}
            else:
                nid = self.node(
                    f"fn:{f.file}::{f.name}", type="Function", label=f.name,
                    file=f.file, line=f.line, meta={"module": f.module_path},
                )
            self.fn_by_crate[(crate, f.name)] = nid

    def add_accounts(self) -> None:
        for st in self.sa.accounts_structs:
            crate = crate_of(self.sa, st.file)
            ix_node = self.instruction_for(st)
            names = {e.name for e in st.accounts}

            for e in st.accounts:
                nid = self.account_id(st, e)
                self.account_node[(st.file, f"{st.name}.{e.name}")] = nid
                self.node(
                    nid, type=self.account_type(e), label=e.name, file=st.file, line=e.line,
                    meta={
                        "struct": st.name,
                        "kind": e.kind,
                        "inner_ty": e.inner_ty,
                        "ty_raw": e.ty_raw,
                        "mut": e.is_mut,
                        "init": e.is_init,
                        "signer": e.is_signer_type,
                        "constraints": [c.key for c in e.constraints],
                    },
                )
                # Findings reference the same account through pda:/auth: ids; map them here so
                # the graph and the findings panel stay linked in both directions.
                for prefix in ("acct", "pda", "auth"):
                    self.alias[f"{prefix}:{st.file}::{st.name}.{e.name}"] = nid

                if ix_node:
                    self.edge(ix_node, nid, "WRITES" if e.is_mut else "READS")

                state = self.state_by_crate.get((crate, e.inner_ty or ""))
                if state:
                    self.edge(nid, state, "ASSOCIATED_WITH")

            # Relationships between accounts in the same context.
            for e in st.accounts:
                nid = self.account_node[(st.file, f"{st.name}.{e.name}")]
                for c in e.constraints:
                    if c.key == "has_one" and c.value:
                        other = c.value.replace(" ", "")
                        if other in names:
                            self.edge(
                                self.account_node[(st.file, f"{st.name}.{other}")], nid,
                                "CONTROLS", label="has_one",
                            )
                    if c.key == "seeds" and c.value:
                        for seed in seed_accounts(c.value, names):
                            self.edge(
                                nid, self.account_node[(st.file, f"{st.name}.{seed}")],
                                "DERIVES", label="seed",
                            )

    def add_calls(self) -> None:
        for f in self.sa.functions:
            crate = crate_of(self.sa, f.file)
            src = self.fn_by_crate.get((crate, f.name))
            if not src:
                continue
            for call in f.calls:
                name = call.callee.rsplit("::", 1)[-1]
                if name in NOISE_CALLS:
                    continue
                dst = self.fn_by_crate.get((crate, name))
                if dst:
                    self.edge(src, dst, "CALLS")

    def add_cpi(self) -> None:
        for f in self.sa.functions:
            crate = crate_of(self.sa, f.file)
            src = self.fn_by_crate.get((crate, f.name))
            if not src:
                continue
            for call in (c for c in f.calls if c.is_cpi):
                cid = self.node(
                    f"cpi:{f.file}::{f.name}@{call.line}", type="CPI", label=call.callee,
                    file=f.file, line=call.line, meta={"callee": call.callee},
                )
                self.edge(src, cid, "INVOKES")
                # Link the CPI to the program accounts available in this instruction's context.
                st = next(
                    (s for s in self.sa.accounts_structs
                     if s.name == f.ctx_type and crate_of(self.sa, s.file) == crate),
                    None,
                )
                if st:
                    for e in st.accounts:
                        if "program" in e.name and (nid := self.account_node.get(
                            (st.file, f"{st.name}.{e.name}")
                        )):
                            self.edge(cid, nid, "INVOKES", label="target")

    def add_findings(self) -> None:
        for fd in self.sa.findings:
            fid = self.node(
                fd.id, type="SecurityFinding", label=f"{fd.rule_id} {fd.title}",
                file=fd.file, line=fd.line, risk=fd.severity,
                meta={"rule_id": fd.rule_id, "severity": fd.severity, "confidence": fd.confidence},
            )
            # Rewrite references to canonical node ids so both directions resolve.
            fd.node_ids = [self.alias.get(n, n) for n in fd.node_ids]
            for target in dict.fromkeys(fd.node_ids):
                if target in self.nodes:
                    self.edge(target, fid, "VULNERABLE_TO", label=fd.rule_id)
                    self.nodes[target].finding_ids.append(fd.id)

    def propagate_risk(self) -> None:
        by_node: dict[str, list[str]] = defaultdict(list)
        for fd in self.sa.findings:
            for n in fd.node_ids:
                by_node[n].append(fd.severity)
        for nid, sevs in by_node.items():
            if nid in self.nodes:
                self.nodes[nid].risk = min(sevs, key=lambda s: SEVERITY_RANK[s])

    # -- helpers --------------------------------------------------------------

    def instruction_for(self, st: AccountsStruct) -> str | None:
        crate = crate_of(self.sa, st.file)
        for f in self.sa.functions:
            if (
                f.is_instruction
                and f.ctx_type == st.name
                and crate_of(self.sa, f.file) == crate
                and f.program
            ):
                return f"ix:{f.program}::{f.name}"
        return None

    def account_id(self, st: AccountsStruct, e: AccountEntry) -> str:
        return f"acct:{st.file}::{st.name}.{e.name}"

    def account_type(self, e: AccountEntry) -> str:
        if any(c.key == "seeds" for c in e.constraints):
            return "PDA"
        if e.is_signer_type or any(w in e.name.lower() for w in AUTHORITY_WORDS):
            return "Authority"
        if e.inner_ty in ("TokenAccount", "Mint"):
            return "TokenAccount"
        return "Account"


SEED_IDENT = re.compile(r"([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*key\s*\(\s*\)")


def seed_accounts(seeds_value: str, names: set[str]) -> list[str]:
    """Account names a PDA is derived from, e.g. `[b"vault", authority.key().as_ref()]`."""
    return [m for m in SEED_IDENT.findall(seeds_value) if m in names]


def find_findings_index(findings: list[Finding]) -> dict[str, Finding]:
    return {f.id: f for f in findings}
