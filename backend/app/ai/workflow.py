"""LangGraph threat-modelling workflow.

Three calls in two layers.

`assess` reads the static analysis and produces the architecture summary and the STRIDE
threats. `discover` reads the program *source* and reports what the static rules do not cover —
arithmetic, account lifecycle, discriminator confusion, business-logic authorisation. They
share no input, so they run in parallel and the layer costs max(assess, discover) rather than
the sum. `exploit` then reads both and produces the attack paths and the risk rating.

Why `discover` exists: `build_context` carries source only inside a finding's `code_evidence`,
so before it a repository with no findings reached the model with zero lines of code.
squads-protocol/v4 returned an empty threat model because there was nothing to read, which is
not the same claim as "the code is sound".

Its output is `Observation`, never `Finding`. A Finding comes from a rule whose suppression
conditions were tested against audited repositories; an Observation is a model reading code,
and it is counted, rendered and reported separately so the static finding count keeps meaning
what it says.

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
    Observation,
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
    observations: list[dict]
    attack_paths: list[dict]
    risk: dict
    errors: Annotated[list[str], lambda a, b: a + b]


# ---------------------------------------------------------------- context packing


def _clip(s: str, n: int) -> str:
    s = s.strip()
    return s if len(s) <= n else s[:n] + " …"


def _covered(sa: StaticAnalysis) -> str:
    """What the rules already reported, so `discover` does not restate it.

    Measured without this: three of four observations on the vulnerable sample were
    rephrasings of TF-001/002/004 findings sitting beside them in the same report.
    """
    if not sa.findings:
        return "(nothing — the rules found no missing validation)"
    lines = []
    for f in sorted(sa.findings, key=lambda f: SEVERITIES.index(f.severity))[:60]:
        where = f.function or f.account or f.file
        lines.append(f"- {f.rule_id} at {where}: {f.title}")
    return "\n".join(lines)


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

# Observations are unconfirmed by construction, so the ladder stops at `medium`. Measured:
# given `critical`/`high` the model rated a missing fee bound on the deliberately-vulnerable
# sample `critical`, which would have out-shouted the real arbitrary-CPI finding beside it.
OBS_SEVERITIES = ["medium", "low", "info"]

DISCOVER_SYSTEM = """You are a Solana/Anchor security auditor reading program source that a \
static analyser has already processed. That analyser implements six rules only — missing \
signer, missing owner, PDA derivation, account relationship, arbitrary CPI, caller-controlled \
close destination — so its silence is not evidence of safety.

Report what those six rules cannot see.

Hard rules:
1. Quote the source. Every observation carries `quote`: text copied verbatim from the listing \
below, long enough to locate but no longer than a few lines. An observation whose quote is not \
found in the source is discarded automatically, so do not paraphrase, reformat or re-indent it.
2. Apply what Anchor already guarantees before reporting anything. `Account<'info, T>` checks \
the owner and the discriminator. `Signer<'info>` checks the signature. `#[account(has_one = \
x)]` checks the relationship. `seeds` + `bump` check the derivation. `Program<'info, System>` \
is pinned to a known address. Anchor also rejects two mutable accounts that turn out to be the \
same address unless the field is marked `dup`, so duplicate-account reports are false \
positives on current Anchor. Reporting any of these is wrong, and the rules cover them anyway.
3. Stay out of the rules' territory. Look at: unchecked arithmetic (`+`, `-`, `*`, `as` \
casts where `checked_*` is used elsewhere in the crate), account reinitialisation and \
`init_if_needed`, close-then-reuse, discriminator confusion between account types, PDA seeds \
that collide across authorities, rent exemption, sysvar validation, unvalidated oracle data, \
and authorisation that exists in the account context but is never enforced in the handler \
body.
4. Prefer silence. On audited code the correct answer is usually an empty list. A padded list \
is worse than an empty one, because every entry costs a reviewer time.
5. You are not ranking the program. Severity here is capped at `medium` because nothing you \
report has been confirmed against the program's intent.
6. Do not repeat what is already reported. The list below is what the rules found. Restating \
one of those entries in your own words adds nothing and pushes the genuinely new item down \
the page.

=== ALREADY REPORTED BY THE STATIC RULES ===
{covered}
=== END ALREADY REPORTED ===

=== PROGRAM SOURCE ===
{source}
=== END PROGRAM SOURCE ==="""

DISCOVER_PROMPT = """List what the five-rule static analyser could not have found. For each \
one give the instruction it affects, the verbatim quote, what goes wrong, and the fix."""

DISCOVER_SCHEMA = {
    "type": "object",
    "properties": {
        "observations": {
            "type": "array",
            "items": {
                "type": "object",
                "properties": {
                    "id": {"type": "string", "description": "obs:AI-001, obs:AI-002, …"},
                    "title": {"type": "string", "description": "One line. The defect, not the fix."},
                    "category": {
                        "type": "string",
                        "description": "One or two words: arithmetic, reinitialization, "
                        "close-reuse, type-cosplay, duplicate-accounts, pda-collision, rent, "
                        "sysvar, oracle, business-logic.",
                    },
                    "severity": {"type": "string", "enum": OBS_SEVERITIES},
                    "file": {"type": "string", "description": "Repo-relative path from the listing header."},
                    "instruction": {"type": "string"},
                    "quote": {"type": "string", "description": "Verbatim from the source. Checked."},
                    "description": {"type": "string"},
                    "recommendation": {"type": "string"},
                },
                "required": [
                    "id", "title", "category", "severity", "file",
                    "instruction", "quote", "description", "recommendation",
                ],
                "additionalProperties": False,
            },
        }
    },
    "required": ["observations"],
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

Threats (from the static rules — confirmed by code evidence):
{threats}

Unconfirmed observations (a model reading source the rules do not cover). A path may use one \
as a step when a confirmed threat supplies the entry, but a path built only from these is \
speculation: do not produce one, and do not let them move the overall rating on their own.
{observations}"""


def _node(
    name: str,
    prompt: str,
    schema: dict,
    keys: tuple[str, ...],
    max_tokens: int,
    model: str | None = None,
    effort: str | None = None,
):
    """One graph node. A failed call degrades those sections instead of killing the analysis."""

    def run(state: State, *, client: ClaudeClient, system: str) -> dict:
        # Earlier output goes in as JSON: a repr of Python dicts is noise to read.
        filled = prompt.format(
            architecture=state.get("architecture") or "(unavailable)",
            threats=json.dumps(state.get("threats") or [], indent=1)[:14000],
            observations=json.dumps(state.get("observations") or [], indent=1)[:8000],
        )
        try:
            data = client.ask(
                system, filled, schema, max_tokens=max_tokens, model=model, effort=effort
            )
        except ClaudeError as e:
            log.warning("workflow node %s failed: %s", name, e)
            return {"errors": [f"{name}: {e}"]}
        return {sk: data[rk] for sk, rk in keys if rk in data}

    return run


def build_threat_model(
    client: ClaudeClient,
    sa: StaticAnalysis,
    graph: SecurityGraph,
    source: str = "",
) -> ThreatModel:
    from langgraph.graph import END, START, StateGraph

    from .claude import DISCOVER_EFFORT, DISCOVER_MODEL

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
    if source:
        g.add_node(
            "discover",
            lambda state: _node(
                "discover",
                DISCOVER_PROMPT,
                DISCOVER_SCHEMA,
                (("observations", "observations"),),
                24000,
                model=DISCOVER_MODEL,
                effort=DISCOVER_EFFORT,
            )(
                state,
                client=client,
                system=DISCOVER_SYSTEM.format(source=source, covered=_covered(sa)),
            ),
        )
        # Parallel with `assess`: they share no input, so the layer costs the longer of the
        # two rather than their sum. `exploit` fans both in.
        g.add_edge(START, "discover")
        g.add_edge("discover", "exploit")
    g.add_edge("assess", "exploit")
    g.add_edge("exploit", END)

    final: State = g.compile().invoke(
        {
            "architecture": "",
            "threats": [],
            "observations": [],
            "attack_paths": [],
            "risk": None,
            "errors": [],
        }
    )

    risk = final.get("risk")
    return ThreatModel(
        provider=f"claude:{client.model}",
        is_mock=False,
        architecture_summary=final.get("architecture") or "",
        threats=[Threat(**t) for t in final.get("threats") or []],
        attack_paths=[AttackPath(**p) for p in final.get("attack_paths") or []],
        observations=[Observation(**o) for o in final.get("observations") or []],
        risk=RiskSummary(**risk) if risk else None,
        # Node failures belong next to the validator's rejections: both are "the AI said
        # something we did not keep", and the UI already shows that list.
        dropped=list(final.get("errors") or []),
    )
