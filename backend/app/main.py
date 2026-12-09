"""SolveThreat API.

Pipeline: clone -> static analysis -> graph -> AI threat model -> AnalysisResult.
The dashboard, the graph and the PDF all render from that one object, so they cannot drift.
"""

from __future__ import annotations

import logging
import threading
import time
from contextlib import asynccontextmanager
from typing import AsyncIterator

from fastapi import BackgroundTasks, FastAPI, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware

from . import analyzer, config, graph, repo, store
from .ai import source as ai_source
from .ai.base import get_provider
from .ai.validate import validate
from .report import builder
from .schemas import AnalysisResult, AnalysisSummary, AnalyzeRequest, RepoInfo, Stats

log = logging.getLogger("solvethreat")

@asynccontextmanager
async def lifespan(_: FastAPI) -> AsyncIterator[None]:
    store.init()
    yield


app = FastAPI(title="SolveThreat API", version="0.1.0", lifespan=lifespan)
app.add_middleware(
    CORSMiddleware,
    allow_origins=config.CORS_ORIGINS,
    allow_origin_regex=r"https://.*\.vercel\.app" if "*" not in config.CORS_ORIGINS else None,
    allow_methods=["GET", "POST"],
    allow_headers=["*"],
)

# Cloning and parsing are CPU and disk heavy; without this one client can exhaust the host.
_slots = threading.BoundedSemaphore(config.MAX_CONCURRENT_ANALYSES)


@app.get("/health")
def health() -> dict:
    try:
        binary = str(analyzer.binary())
    except analyzer.AnalyzerError as exc:
        return {"ok": False, "analyzer": str(exc), "pdf": builder.pdf_available(), "ai": _ai_name()}
    return {"ok": True, "analyzer": binary, "pdf": builder.pdf_available(), "ai": _ai_name()}


def _ai_name() -> str:
    """Which provider a deployment actually resolved. Reports the name only — never the key."""
    try:
        return getattr(get_provider(), "name", "unknown")
    except Exception as exc:  # a missing optional dependency must not take /health down
        return f"unavailable: {type(exc).__name__}"


@app.get("/api/samples")
def samples() -> list[dict]:
    """Bundled Anchor projects, analyzable with no network access."""
    if not config.SAMPLES_DIR.is_dir():
        return []
    return [
        {"id": f"sample:{p.name}", "name": p.name}
        for p in sorted(config.SAMPLES_DIR.iterdir())
        if (p / "Anchor.toml").is_file()
    ]


@app.get("/api/analyses", response_model=list[AnalysisSummary])
def list_analyses() -> list[AnalysisSummary]:
    return [
        AnalysisSummary(
            analysis_id=r.analysis_id,
            status=r.status,
            repo_url=r.repo.url,
            created_at=r.created_at,
            findings=len(r.findings),
            data_source=r.data_source,
        )
        for r in store.recent()
    ]


@app.post("/api/analyze", response_model=AnalysisSummary, status_code=202)
def analyze(req: AnalyzeRequest, tasks: BackgroundTasks) -> AnalysisSummary:
    result = AnalysisResult(
        analysis_id=repo.new_id(),
        status="queued",
        repo=RepoInfo(url=req.repo_url, name=req.repo_url.rstrip("/").rsplit("/", 1)[-1]),
    )
    store.save(result)
    tasks.add_task(_run, result.analysis_id, req)
    return AnalysisSummary(
        analysis_id=result.analysis_id,
        status=result.status,
        repo_url=req.repo_url,
        created_at=result.created_at,
    )


@app.get("/api/analysis/{analysis_id}", response_model=AnalysisResult)
def get_analysis(analysis_id: str, include_ast: bool = False) -> AnalysisResult:
    result = _load(analysis_id)
    if include_ast:
        return result
    # The raw AST is large and the dashboard never needs it; serve it only on request.
    return result.model_copy(update={"static_analysis": None})


@app.get("/api/analysis/{analysis_id}/report.html", response_class=Response)
def report_html(analysis_id: str) -> Response:
    return Response(builder.render_html(_done(analysis_id)), media_type="text/html; charset=utf-8")


@app.get("/api/analysis/{analysis_id}/report.pdf", response_class=Response)
def report_pdf(analysis_id: str) -> Response:
    result = _done(analysis_id)
    try:
        pdf = builder.render_pdf(result)
    except builder.ReportError as exc:
        # 503, not 500: the request is fine, this host just cannot render PDFs.
        raise HTTPException(503, str(exc)) from exc
    return Response(
        pdf,
        media_type="application/pdf",
        headers={
            "Content-Disposition": f'attachment; filename="{builder.filename(result, "pdf")}"'
        },
    )


def _load(analysis_id: str) -> AnalysisResult:
    result = store.get(analysis_id)
    if not result:
        raise HTTPException(404, "analysis not found")
    return result


def _done(analysis_id: str) -> AnalysisResult:
    result = _load(analysis_id)
    if result.status != "done":
        raise HTTPException(409, f"analysis is {result.status}; a report needs a finished analysis")
    return result


def _run(analysis_id: str, req: AnalyzeRequest) -> None:
    result = store.get(analysis_id)
    if result is None:
        return
    if not _slots.acquire(timeout=config.QUEUE_TIMEOUT_S):
        result.status, result.error = "error", "server busy: analysis queue timed out"
        store.save(result)
        return

    started = time.perf_counter()
    checkout = None
    try:
        result.status = "running"
        store.save(result)

        checkout = repo.fetch(req.repo_url, samples_dir=config.SAMPLES_DIR)
        result.repo = RepoInfo(
            url=req.repo_url,
            name=checkout.name,
            ref=checkout.ref,
            commit=checkout.commit,
            files_analyzed=checkout.file_count,
            files_excluded=checkout.excluded,
        )

        sa = analyzer.run(checkout.path)
        result.static_analysis = sa
        result.programs = sa.programs
        # build() rewrites finding.node_ids to canonical graph ids, so it runs before the
        # findings are published.
        result.graph = graph.build(sa)
        result.findings = sa.findings
        result.data_source = "static"

        if req.use_ai:
            # The static analysis already succeeded. An AI failure degrades the threat model;
            # it must not discard findings that have code evidence behind them.
            try:
                provider = get_provider()
                limit = config.AI_DAILY_LIMIT
                # The mock provider costs nothing, so only a paid run draws on the budget.
                if provider.is_mock or limit < 0 or store.claim_ai_slot(limit):
                    # Read while the checkout still exists — `finally` removes it below.
                    src = "" if provider.is_mock else ai_source.collect(sa, checkout.path)
                    tm = validate(
                        provider.threat_model(sa, result.graph, src), sa, result.graph, src
                    )
                    result.threat_model = tm
                    result.data_source = "mock" if tm.is_mock else "static_ai"
                else:
                    result.ai_error = (
                        f"daily AI budget reached ({limit}/day); static analysis only"
                    )
            except Exception as exc:
                log.exception("threat modelling failed for %s", analysis_id)
                result.ai_error = f"{type(exc).__name__}: {exc}"

        result.stats = _stats(result, started)
        result.status = "done"
    except (repo.RepoError, analyzer.AnalyzerError) as exc:
        result.status, result.error = "error", str(exc)
    except Exception as exc:  # an analysis must never be left stuck in "running"
        log.exception("analysis %s failed", analysis_id)
        result.status, result.error = "error", f"unexpected error: {exc}"
    finally:
        _slots.release()
        if checkout:
            checkout.cleanup()
        store.save(result)


def _stats(result: AnalysisResult, started: float) -> Stats:
    sa = result.static_analysis
    by_sev: dict[str, int] = {}
    by_conf: dict[str, int] = {}
    for f in result.findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_conf[f.confidence] = by_conf.get(f.confidence, 0) + 1
    return Stats(
        programs=len(sa.programs) if sa else 0,
        instructions=sum(len(p.instructions) for p in sa.programs) if sa else 0,
        accounts=sum(len(s.accounts) for s in sa.accounts_structs) if sa else 0,
        functions=len(sa.functions) if sa else 0,
        nodes=len(result.graph.nodes),
        edges=len(result.graph.edges),
        findings_by_severity=by_sev,
        findings_by_confidence=by_conf,
        duration_ms=int((time.perf_counter() - started) * 1000),
    )
