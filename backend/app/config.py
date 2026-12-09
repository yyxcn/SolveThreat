"""Runtime configuration. Everything a deployment needs to change lives here, from the
environment only — never from code, and never from a committed file (CLAUDE.md rule 6)."""

from __future__ import annotations

import os
from pathlib import Path

BACKEND_DIR = Path(__file__).resolve().parents[1]
PROJECT_ROOT = BACKEND_DIR.parent


def _load_dotenv() -> None:
    """Read `.env` without overriding a variable the environment already set.

    Keeps local runs and `docker compose` (which injects real env vars) on the same code path.
    Hand-rolled: a parser this small is not worth a dependency.
    """
    f = PROJECT_ROOT / ".env"
    if not f.is_file():
        return
    for raw in f.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, _, v = line.partition("=")
        os.environ.setdefault(k.strip(), v.strip().strip("\"'"))


_load_dotenv()


def _path(env: str, default: Path) -> Path:
    """A relative value resolves against the project root, not the current directory.

    `.env` ships relative paths (`./work`), and the API, the dev script and the tests all run
    from different directories — anchoring them here keeps one configured path meaning one place.
    """
    p = Path(os.environ.get(env, default)).expanduser()
    return p if p.is_absolute() else (PROJECT_ROOT / p).resolve()


def _int(env: str, default: int) -> int:
    try:
        return int(os.environ.get(env, default))
    except ValueError:
        return default


SAMPLES_DIR = _path("TF_SAMPLES_DIR", PROJECT_ROOT / "samples")
WORK_DIR = _path("TF_WORK_DIR", PROJECT_ROOT / "work")
DB_PATH = _path("TF_DB", WORK_DIR / "threatforge.db")
ANALYZER_BIN = _path("TF_ANALYZER_BIN", PROJECT_ROOT / "analyzer/target/release/tf-analyzer")

# Comma-separated list. "*" allows any origin — acceptable for a public read-only demo.
CORS_ORIGINS = [
    o.strip()
    for o in os.environ.get(
        "TF_CORS_ORIGINS", "http://localhost:3000,http://127.0.0.1:3000"
    ).split(",")
    if o.strip()
]

# Cloning and parsing are the expensive steps; without a cap one client can exhaust the host.
MAX_CONCURRENT_ANALYSES = _int("TF_MAX_CONCURRENT", 2)
QUEUE_TIMEOUT_S = _int("TF_QUEUE_TIMEOUT", 120)
RETENTION = _int("TF_RETENTION", 200)  # analyses kept in the database
# Paid AI threat models per UTC day. -1 (the default) means no cap; 0 disables the AI layer.
AI_DAILY_LIMIT = _int("TF_AI_DAILY_LIMIT", -1)

WORK_DIR.mkdir(parents=True, exist_ok=True)
