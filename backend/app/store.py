"""Persistent analysis store.

SQLite from the standard library — no new dependency, and results survive a restart or a
second uvicorn worker, which an in-process dict does not.
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from typing import Iterator

from .config import DB_PATH, RETENTION
from .schemas import AnalysisResult

_SCHEMA = """
CREATE TABLE IF NOT EXISTS analyses (
    id          TEXT PRIMARY KEY,
    created_at  TEXT NOT NULL,
    status      TEXT NOT NULL,
    repo_url    TEXT NOT NULL,
    payload     TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS analyses_created ON analyses (created_at DESC);
"""


@contextmanager
def _db() -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(DB_PATH, timeout=15, isolation_level=None)
    try:
        # WAL lets the poll-heavy read path run while a background analysis writes.
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=10000")
        yield conn
    finally:
        conn.close()


def init() -> None:
    with _db() as conn:
        conn.executescript(_SCHEMA)


def save(result: AnalysisResult) -> None:
    with _db() as conn:
        conn.execute(
            "INSERT INTO analyses (id, created_at, status, repo_url, payload) "
            "VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(id) DO UPDATE SET status=excluded.status, payload=excluded.payload",
            (
                result.analysis_id,
                result.created_at.isoformat(),
                result.status,
                result.repo.url,
                result.model_dump_json(),
            ),
        )
        conn.execute(
            "DELETE FROM analyses WHERE id NOT IN "
            "(SELECT id FROM analyses ORDER BY created_at DESC LIMIT ?)",
            (RETENTION,),
        )


def get(analysis_id: str) -> AnalysisResult | None:
    with _db() as conn:
        row = conn.execute(
            "SELECT payload FROM analyses WHERE id = ?", (analysis_id,)
        ).fetchone()
    return AnalysisResult.model_validate(json.loads(row[0])) if row else None


def recent(limit: int = 50) -> list[AnalysisResult]:
    with _db() as conn:
        rows = conn.execute(
            "SELECT payload FROM analyses ORDER BY created_at DESC LIMIT ?", (limit,)
        ).fetchall()
    return [AnalysisResult.model_validate(json.loads(r[0])) for r in rows]
