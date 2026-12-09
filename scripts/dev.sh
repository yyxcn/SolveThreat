#!/usr/bin/env bash
# Local development: build the analyzer, then run API and web together.
set -euo pipefail
cd "$(dirname "$0")/.."

echo "==> building analyzer"
(cd analyzer && cargo build --release)

echo "==> checking analyzer contract"
python3 scripts/check_analyzer.py

if [ ! -d backend/.venv ]; then
  echo "==> creating backend venv"
  python3 -m venv backend/.venv
  backend/.venv/bin/pip install -q --upgrade pip
  backend/.venv/bin/pip install -q fastapi "uvicorn[standard]" "pydantic>=2" jinja2 weasyprint
fi

# WeasyPrint loads pango/cairo through dyld, which only reads this at process start.
if [ "$(uname)" = "Darwin" ] && [ -d /opt/homebrew/lib ]; then
  export DYLD_FALLBACK_LIBRARY_PATH="/opt/homebrew/lib:${DYLD_FALLBACK_LIBRARY_PATH:-}"
fi

echo "==> api  http://localhost:8000"
(cd backend && exec .venv/bin/uvicorn app.main:app --reload --port 8000) &
API=$!
trap 'kill $API 2>/dev/null || true' EXIT

if [ ! -d frontend/node_modules ]; then
  echo "==> installing web dependencies"
  (cd frontend && pnpm install)
fi

echo "==> web  http://localhost:3000"
(cd frontend && exec pnpm dev)
