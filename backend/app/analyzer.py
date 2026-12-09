"""Run the Rust static analyzer and parse its JSON. The only bridge between Rust and Python."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

from .config import ANALYZER_BIN
from .schemas import StaticAnalysis

TIMEOUT_S = 180


class AnalyzerError(RuntimeError):
    pass


def binary() -> Path:
    path = ANALYZER_BIN
    if not path.is_file():
        raise AnalyzerError(
            f"analyzer binary not found at {path}. Build it: cd analyzer && cargo build --release"
        )
    return path


def run(repo_path: Path) -> StaticAnalysis:
    try:
        proc = subprocess.run(
            [str(binary()), "--path", str(repo_path)],
            capture_output=True, text=True, timeout=TIMEOUT_S,
        )
    except subprocess.TimeoutExpired as exc:
        raise AnalyzerError(f"static analysis timed out after {TIMEOUT_S}s") from exc
    if proc.returncode != 0:
        raise AnalyzerError(f"analyzer failed: {proc.stderr.strip()[:500]}")
    try:
        return StaticAnalysis.model_validate(json.loads(proc.stdout))
    except (json.JSONDecodeError, ValueError) as exc:
        raise AnalyzerError(f"analyzer produced unreadable output: {exc}") from exc
