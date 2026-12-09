"""Reject anything the AI asserts that the static analysis does not support.

This is the enforcement point for CLAUDE.md Critical Rule 5: the AI interprets the graph, it
does not extend it. A threat that cites a node, finding or file we never saw is dropped, and
the drop is recorded so the UI can show it rather than hide it.
"""

from __future__ import annotations

from ..schemas import SecurityGraph, StaticAnalysis, ThreatModel


def _norm(s: str) -> str:
    """Collapse whitespace so a quote survives re-indentation but not rewording."""
    return " ".join(s.split())


def _check_observations(tm: ThreatModel, source: str, dropped: list[str]) -> None:
    """Drop observations whose quote is not literally in the source we analysed.

    Stronger than the id check used for threats: an id can be satisfied by copying a string
    out of the catalogue we handed the model, but a quote has to match code it actually read.
    An observation arriving with no source to check against is dropped too — the discover node
    only runs when there is source, so that combination means the text came from somewhere
    else.
    """
    hay = _norm(source)
    kept = []
    for o in tm.observations:
        q = _norm(o.quote)
        if not q:
            dropped.append(f"observation {o.id}: empty quote, dropped")
        elif not hay:
            dropped.append(f"observation {o.id}: no source to verify against, dropped")
        elif q not in hay:
            dropped.append(f"observation {o.id}: quote not found in analysed source, dropped")
        else:
            kept.append(o)
    tm.observations = kept


def validate(
    tm: ThreatModel, sa: StaticAnalysis, graph: SecurityGraph, source: str = ""
) -> ThreatModel:
    known_nodes = {n.id for n in graph.nodes}
    known_findings = {f.id for f in sa.findings}
    dropped: list[str] = []

    def keep_refs(node_ids: list[str], finding_ids: list[str], label: str) -> tuple[list[str], list[str]]:
        good_nodes = [n for n in node_ids if n in known_nodes]
        good_findings = [f for f in finding_ids if f in known_findings]
        for bad in set(node_ids) - known_nodes:
            dropped.append(f"{label}: unknown node {bad!r}")
        for bad in set(finding_ids) - known_findings:
            dropped.append(f"{label}: unknown finding {bad!r}")
        return good_nodes, good_findings

    threats = []
    for t in tm.threats:
        t.node_ids, t.finding_ids = keep_refs(t.node_ids, t.finding_ids, f"threat {t.id}")
        # A threat with no surviving anchor in real code is unsupported — drop it entirely.
        if t.node_ids or t.finding_ids:
            threats.append(t)
        else:
            dropped.append(f"threat {t.id}: no reference to analyzed code, dropped")

    paths = []
    for p in tm.attack_paths:
        p.node_ids, p.finding_ids = keep_refs(p.node_ids, p.finding_ids, f"path {p.id}")
        if p.node_ids:
            paths.append(p)
        else:
            dropped.append(f"path {p.id}: no reference to analyzed code, dropped")

    tm.threats = threats
    tm.attack_paths = paths
    _check_observations(tm, source, dropped)
    # The provider may already have recorded its own failures here; both belong in the list.
    tm.dropped = list(tm.dropped) + dropped
    return tm
