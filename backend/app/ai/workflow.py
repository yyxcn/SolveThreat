"""LangGraph threat-modelling workflow.

Two calls. `assess` reads the static analysis and produces the architecture summary and the
STRIDE threats; `exploit` reads those threats and produces the attack paths and the risk rating.
Sequential, because the second genuinely needs the first.

Why two and not four: the analysis context is the same for every call, but it cannot be cached
across them — the output JSON schema is part of the cache prefix, so calls that ask for
different shapes each pay a full cache *write* (1.25x) and never read. Measured on a 40k-token
context, four schema-distinct calls cost 5.0 input units against 2.0 for two uncached ones.
Fewer, wider calls is the cheaper and faster shape here. Within one call the schema field order
keeps the reasoning order: architecture before threats, paths before risk.

LangGraph owns the orchestration only. Claude is called through the official `anthropic` SDK
(`claude.py`) so structured outputs and refusal fallbacks stay under our control instead of
behind a wrapper.
"""

from __future__ import annotations

import json
import logging
from typing import Annotated, TypedDict

from ..schemas import (
    AttackPath,
    RiskSummary,
    SecurityGraph,
    StaticAnalysis,
    Threat,
    ThreatModel,
)
from .claude import ClaudeClient, ClaudeError

log = logging.getLogger(__name__)

# Enough context to reason about a program, bounded so a 47-program monorepo still fits.
MAX_FINDINGS = 60
MAX_NODES = 400
EVIDENCE_CHARS = 400

STRIDE = [
    "Spoofing",
    "Tampering",
    "Repudiation",
    "InformationDisclosure",
    "DenialOfService",
    "ElevationOfPrivilege",
]
SEVERITIES = ["critical", "high", "medium", "low", "info"]

SYSTEM = """You are a Solana/Anchor security auditor. You are given the output of a static \
analyser: confirmed findings with file, line and code evidence, plus a graph of the program's \
accounts, instructions and authorities.

Your job is to interpret that evidence. It is not to find new bugs.

Hard rules:
1. Never invent a vulnerability. Every threat and every attack path must cite at least one \
finding id or node id from the catalogue below. A claim you cannot anchor there will be discarded.
2. Never invent an id. Use the exact strings from the catalogue. Do not guess, extend or \
pluralise them.
3. Never contradict the evidence. If a finding says an account has no `seeds` constraint, do not \
write that it has one.
4. Prefer saying less. Two well-anchored threats beat ten speculative ones. If the static \
analysis found nothing, say the program looks sound rather than manufacturing concerns.
5. Write for an engineer who will fix the code. Name the account, the instruction and the \
constraint. No marketing language, no severity inflation.

Solana context you should apply: programs hold no state, so every account is caller-supplied and \
must be validated by the program. Missing signer checks, missing owner checks, unvalidated PDAs, \
unvalidated account relationships and arbitrary CPI are the classes that matter.

=== ANALYSIS CONTEXT ===
{context}
=== END ANALYSIS CONTEXT ==="""


class State(TypedDict, total=False):
    architecture: str
    threats: list[dict]
    attack_paths: list[dict]
    risk: dict
    errors: Annotated[list[str], lambda a, b: a + b]


# ---------------------------------------------------------------- context packing


def _clip(s: str, n: int) -> str:
    s = s.strip()
    return s if len(s) <= n else s[:n] + " …"


def build_context(sa: StaticAnalysis, graph: SecurityGraph) -> str:
    """The analysis, flattened for a prompt. Paths are repo-relative — see CLAUDE.md conventions.

    Nothing here is read from the filesystem: `code_evidence` was already captured by the
    analyser, which never opens a file the sensitive-file filter removed (`repo.py`).
    """
    out: list[str] = []

    out.append("## Programs")
    for p in sa.programs[:40]:
        ix = ", ".join(p.instructions[:25]) or "(none detected)"
        out.append(f"- {p.name} ({p.file}) instructions: {ix}")
    if not sa.programs:
        out.append("- (no #[program] module found)")

    findings = sorted(sa.findings, key=lambda f: SEVERITIES.index(f.severity))[:MAX_FINDINGS]
    out.append(f"\n## Findings ({len(sa.findings)} total, {len(findings)} shown)")
    for f in findings:
        out.append(
            f"\n### {f.id}  [{f.rule_id} {f.severity}/{f.confidence}]  {f.title}\n"
            f"- at: {f.file}:{f.line}"
            + (f"  instruction: {f.function}" if f.function else "")
            + (f"  account: {f.account}" if f.account else "")
            + f"\n- nodes: {', '.join(f.node_ids) or '(none)'}"
            f"\n- why: {_clip(f.description, 600)}"
            f"\n- code:\n```rust\n{_clip(f.code_evidence, EVIDENCE_CHARS)}\n```"
        )
    if not findings:
        out.append("- none. The static analyser found no missing validation.")

    # Finding-referenced nodes first: a threat that cannot cite them is useless.
    required = {nid for f in sa.findings for nid in f.node_ids}
    nodes = [n for n in graph.nodes if n.id in required]
    nodes += [n for n in graph.nodes if n.id not in required and n.risk][: MAX_NODES // 2]
    nodes += [n for n in graph.nodes if n.id not in required and not n.risk][
        : max(0, MAX_NODES - len(nodes))
    ]
    out.append(f"\n## Node id catalogue ({len(graph.nodes)} total, {len(nodes)} shown)")
    out.append("Use these ids verbatim. Any other id is discarded.")
    for n in nodes[:MAX_NODES]:
        risk = f" risk={n.risk}" if n.risk else ""
        out.append(f"- {n.id}  ({n.type}) {n.label}{risk}")

    return "\n".join(out)


# ---------------------------------------------------------------- schemas

_REF = {
    "node_ids": {"type": "array", "items": {"type": "string"}},
    "finding_ids": {"type": "array", "items": {"type": "string"}},
}

_ARCH_FIELD = {
    "type": "string",
    "description": "3-6 sentences: what the program does, which accounts hold value or authority, "
    "and where the trust boundaries are. Plain prose, no bullet list.",
}

ASSESS_SCHEMA = {
    "type": "object",
    "properties": {
        # Order matters: the model fills these in sequence, so the architecture is settled
        # before the threats are classified against it.
        "architecture_summary": _ARCH_FIELD,
        "threats": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "threat:AI-001, threat:AI-002, …"},
                    "category": {"type": "string", "enum": STRIDE},
                    "title": {"type": "string"},
                    "description": {
                        "type": "string",
                        "description": "What an attacker does, concretely, and what they gain. "
                        "Name the instruction and account.",
                    },
                    "severity": {"type": "string", "enum": SEVERITIES},
                    **_REF,
                },
                "required": [
                    "id",
                    "category",
                    "title",
                    "description",
                    "severity",
                    "node_ids",
                    "finding_ids",
                ],
                "additionalProperties": False,
            },
        },
    },
    "required": ["architecture_summary", "threats"],
    "additionalProperties": False,
}

EXPLOIT_SCHEMA = {
    "type": "object",
    "properties": {
        "attack_paths": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "path:AI-001, path:AI-002, …"},
                    "title": {"type": "string"},
                    "description": {"type": "string"},
                    "severity": {"type": "string", "enum": SEVERITIES},
                    "steps": {
                        "type": "array",
                        "items": {"type": "string"},
                        "description": "Ordered transaction-level steps an attacker performs.",
                    },
                    **_REF,
                },
                "required": [
                    "id",
                    "title",
                    "description",
                    "severity",
                    "steps",
                    "node_ids",
                    "finding_ids",
                ],
                "additionalProperties": False,
            },
        },
        "risk": {
            "type": "object",
            "properties": {
                "overall": {"type": "string", "enum": SEVERITIES},
                "rationale": {
                    "type": "string",
                    "description": "2-4 sentences justifying the rating.",
                },
                "top_risks": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "At most 5, highest first, one line each.",
                },
            },
            "required": ["overall", "rationale", "top_risks"],
            "additionalProperties": False,
        },
    },
    "required": ["attack_paths", "risk"],
    "additionalProperties": False,
}


# ---------------------------------------------------------------- nodes

ASSESS_PROMPT = """Do two things, in this order.

1. Summarise the architecture and the trust boundaries of the program(s), from the analysis \
context only.

2. Classify the findings into STRIDE threats. One threat per distinct attacker capability — \
merge findings that grant the same capability on the same instruction rather than repeating \
them, and cite every finding id you merged. If there are no findings, return an empty list."""

EXPLOIT_PROMPT = """Do two things, in this order.

1. Build the attack paths that chain the threats below into something an attacker actually \
gains: drained funds, seized authority, corrupted accounting. A path must combine evidence that \
already exists. If no chain is supported, return an empty list — a single-step threat is already \
covered by the threat itself and is not a path. At most 4, highest impact first.

2. Rate the overall risk. Weigh exploitability and what is at stake, not the count of findings: \
one unauthenticated withdrawal is worse than ten cosmetic issues. If there are no threats, say \
the program looks sound on this evidence and rate it `info`.

Architecture:
{architecture}

Threats:
{threats}"""


def _node(name: str, prompt: str, schema: dict, keys: tuple[str, ...], max_tokens: int):
    """One graph node. A failed call degrades those sections instead of killing the analysis."""

    def run(state: State, *, client: ClaudeClient, system: str) -> dict:
        # Earlier output goes in as JSON: a repr of Python dicts is noise to read.
        filled = prompt.format(
            architecture=state.get("architecture") or "(unavailable)",
            threats=json.dumps(state.get("threats") or [], indent=1)[:14000],
        )
        try:
            data = client.ask(system, filled, schema, max_tokens=max_tokens)
        except ClaudeError as e:
            log.warning("workflow node %s failed: %s", name, e)
            return {"errors": [f"{name}: {e}"]}
        return {sk: data[rk] for sk, rk in keys if rk in data}

    return run


def build_threat_model(
    client: ClaudeClient, sa: StaticAnalysis, graph: SecurityGraph
) -> ThreatModel:
    from langgraph.graph import END, START, StateGraph

    system = SYSTEM.format(context=build_context(sa, graph))

    def bind(fn):
        return lambda state: fn(state, client=client, system=system)

    g = StateGraph(State)
    g.add_node(
        "assess",
        bind(
            _node(
                "assess",
                ASSESS_PROMPT,
                ASSESS_SCHEMA,
                (("architecture", "architecture_summary"), ("threats", "threats")),
                12000,
            )
        ),
    )
    g.add_node(
        "exploit",
        bind(
            _node(
                "exploit",
                EXPLOIT_PROMPT,
                EXPLOIT_SCHEMA,
                (("attack_paths", "attack_paths"), ("risk", "risk")),
                10000,
            )
        ),
    )
    g.add_edge(START, "assess")
    g.add_edge("assess", "exploit")
    g.add_edge("exploit", END)

    final: State = g.compile().invoke(
        {"architecture": "", "threats": [], "attack_paths": [], "risk": None, "errors": []}
    )

    risk = final.get("risk")
    return ThreatModel(
        provider=f"claude:{client.model}",
        is_mock=False,
        architecture_summary=final.get("architecture") or "",
        threats=[Threat(**t) for t in final.get("threats") or []],
        attack_paths=[AttackPath(**p) for p in final.get("attack_paths") or []],
        risk=RiskSummary(**risk) if risk else None,
        # Node failures belong next to the validator's rejections: both are "the AI said
        # something we did not keep", and the UI already shows that list.
        dropped=list(final.get("errors") or []),
    )
