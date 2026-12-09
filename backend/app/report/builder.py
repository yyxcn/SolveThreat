"""Render the audit report.

HTML is always available; PDF needs WeasyPrint's native libraries (pango/cairo), which some
hosts lack. The HTML route is therefore the guaranteed path — it carries print styles, so a
browser can produce the same PDF when the server cannot.
"""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader, select_autoescape

from ..schemas import SEVERITY_RANK, AnalysisResult, Finding

TEMPLATE_DIR = Path(__file__).resolve().parent
ASSET_NODE_TYPES = {"Account", "PDA", "Authority", "TokenAccount", "State", "Asset"}

# Autoescape matters here: `code_evidence` is attacker-influenced source text.
_env = Environment(
    loader=FileSystemLoader(TEMPLATE_DIR),
    autoescape=select_autoescape(["html", "j2"]),
    trim_blocks=True,
    lstrip_blocks=True,
)


class ReportError(RuntimeError):
    pass


def render_html(r: AnalysisResult) -> str:
    findings = sorted(r.findings, key=lambda f: SEVERITY_RANK[f.severity])
    tm = r.threat_model
    sa = r.static_analysis

    ctx_by_ix = {f.name: f.ctx_type for f in (sa.functions if sa else []) if f.is_instruction}

    def findings_for_ix(ix: str) -> list[Finding]:
        return [f for f in findings if f.function == ix]

    sev_counts = [
        (sev, n)
        for sev, n in sorted(
            r.stats.findings_by_severity.items(), key=lambda kv: SEVERITY_RANK[kv[0]]
        )
        if n
    ]
    rule_rows = sorted(
        {(f.rule_id, f.detection_method, f.cwe) for f in findings},
        key=lambda t: t[0],
    )

    return _env.get_template("template.html.j2").render(
        r=r,
        s=r.stats,
        mock=r.data_source == "mock",
        now=datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"),
        findings=findings,
        confirmed=[f for f in findings if f.confidence == "confirmed"],
        review=[f for f in findings if f.confidence != "confirmed"],
        top=findings[:3],
        sev_counts=sev_counts,
        assets=sorted(
            (n for n in r.graph.nodes if n.type in ASSET_NODE_TYPES),
            key=lambda n: (str(n.meta.get("struct") or ""), n.label),
        ),
        threats=tm.threats if tm else [],
        observations=tm.observations if tm else [],
        paths=tm.attack_paths if tm else [],
        risk=tm.risk if tm else None,
        architecture=tm.architecture_summary if tm else "",
        dropped=tm.dropped if tm else [],
        parse_errors=sa.parse_errors if sa else [],
        ctx_of=ctx_by_ix.get,
        findings_for_ix=findings_for_ix,
        rule_rows=rule_rows,
    )


def pdf_available() -> bool:
    try:
        import weasyprint  # noqa: F401
    except Exception:
        return False
    return True


def render_pdf(r: AnalysisResult) -> bytes:
    try:
        from weasyprint import HTML
    except Exception as exc:  # native libs missing on this host
        raise ReportError(
            "PDF rendering is unavailable: WeasyPrint could not load its native libraries "
            f"({exc}). Use the HTML report and print to PDF, or install pango/cairo."
        ) from exc
    return HTML(string=render_html(r)).write_pdf()


def filename(r: AnalysisResult, ext: str) -> str:
    safe = "".join(c if c.isalnum() or c in "-_" else "-" for c in r.repo.name) or "report"
    stamp = r.created_at.strftime("%Y%m%d")
    return f"solvethreat-{safe}-{stamp}.{ext}"
