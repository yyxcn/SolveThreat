# SolveThreat

AI-assisted security analysis for Solana / Anchor programs. Give it a GitHub repository; it
parses the Rust source into an AST, applies Solana-specific validation rules, maps the result
onto an interactive security graph, and produces a PDF audit report.

**It never executes the code it analyses.**

```
GitHub URL → clone → Rust/Anchor AST → security rules → knowledge graph → AI threat model → PDF
```

## Quick start

```bash
git clone <this repo> && cd Solana-Busan
./scripts/dev.sh          # builds the analyzer, runs API :8000 and web :3000
```

Open <http://localhost:3000>, click the **vault-vulnerable** sample, press **Analyze**.

With Docker — this is the deployment path, verified end to end (clone, analysis, Claude
workflow and PDF all run inside the containers):

```bash
cp .env.example .env        # set TF_AI_PROVIDER=claude and ANTHROPIC_API_KEY for the AI layer
docker compose up --build   # web :3000, api :8000
```

To put it on a public server, use `deploy/` instead — it puts Caddy in front so the frontend
and the API share one domain, which removes the CORS configuration and the build-time API URL:

```bash
ssh ubuntu@<your-server>
curl -fsSL https://raw.githubusercontent.com/yyxcn/SolveThreat/main/deploy/provision.sh | bash
```

[`docs/deploy.md`](docs/deploy.md) walks through it from an empty Oracle Cloud account,
including the two firewalls Oracle puts in your way and how to get HTTPS without owning a
domain. **Read the first section before exposing a key**: an analysis costs about $0.39 and a
reachable endpoint with a key on it is spendable by anyone who finds it, so `TF_AI_DAILY_LIMIT`
is the only thing standing between a demo link and a bill. `TF_AI_PROVIDER=mock` runs the whole
pipeline with no key at all.

## What it finds

| Rule | Detects |
|---|---|
| TF-001 | Instruction requires no signature / authority account does not sign |
| TF-002 | Unchecked account used without an owner check |
| TF-003 | PDA used without `seeds` derivation, or `seeds` without `bump` |
| TF-004 | Account relationship (`has_one`) not validated |
| TF-005 | CPI to a program account that is never validated |
| TF-006 | `close = target` where the caller names the destination |

A rule ships only if every hit on four audited repositories (anchor, drift, squads,
program-examples) survives human review, and it fires on `samples/vault-vulnerable` while
staying silent on `samples/vault-safe`. One rule was written, measured and deleted under that
gate — see [`docs/tool-evaluation.md`](docs/tool-evaluation.md), which also records why no
off-the-shelf analyser is used.

Rules are defined in [`docs/security-rules.md`](docs/security-rules.md), each paired with the
suppression conditions for whatever Anchor already guarantees. A missing pattern is never, by
itself, a finding.

Measured on `solana-developers/program-examples` (47 programs, 110 instructions): **12 findings
in 2.0 s**, down from 174 before the false-positive work.

## Layout

| Path | What it is |
|---|---|
| `analyzer/` | Rust static analysis engine (`syn`). The only source of facts. |
| `backend/` | FastAPI: clone, graph building, AI layer, report rendering |
| `frontend/` | Next.js + React Flow dashboard |
| `samples/` | `vault-vulnerable` (detection target) and `vault-safe` (false-positive control) |
| `docs/` | Architecture, schemas, rule definitions, roadmap |

See [`CLAUDE.md`](CLAUDE.md) for the architecture and the rules this project holds itself to.

## Testing

```bash
cd analyzer && cargo build --release && cd ..
python3 scripts/check_analyzer.py   # asserts the JSON contract and every finding
cd frontend && pnpm lint && pnpm build
```

`check_analyzer.py` asserts both halves of correctness: the vulnerable sample produces exactly
the nine expected findings, and **the safe sample produces none**. The second half is the one
that matters.

## Configuration

Everything is environment-driven — see [`.env.example`](.env.example). No key is ever read
from code or from a committed file.

| Variable | Default | Purpose |
|---|---|---|
| `TF_CORS_ORIGINS` | `http://localhost:3000` | Allowed browser origins |
| `TF_MAX_CONCURRENT` | `2` | Simultaneous clone+analysis jobs |
| `TF_WORK_DIR` | `./work` | SQLite database and temporary clones |
| `TF_ANALYZER_BIN` | `analyzer/target/release/tf-analyzer` | Analyzer path |
| `TF_AI_PROVIDER` | `mock` | `mock` (no key) or `claude` |
| `ANTHROPIC_API_KEY` | — | Only when the provider is `claude` |
| `TF_CLAUDE_MODEL` | `claude-opus-5-5` | Model for the threat-modelling workflow |
| `TF_CLAUDE_EFFORT` | `high` | `low`…`max`. Lower is cheaper and shallower |
| `TF_AI_DAILY_LIMIT` | unset (no cap) | Paid AI runs per UTC day. **Set this before exposing the API** |
| `NEXT_PUBLIC_API` | `http://localhost:8000` | API URL, inlined at **build** time |

## Deployment notes

- `NEXT_PUBLIC_API` is baked into the frontend bundle at build time. Pass it as a Docker build
  arg, not a runtime variable.
- Set `TF_CORS_ORIGINS` to the deployed frontend origin before going public.
- PDF rendering needs pango/cairo. The provided image installs them; a host without them still
  serves `/report.html`, which carries print styles.
- The API mounts `/data` for the SQLite database. Without a volume, analyses are lost on
  restart.
- Clone targets are restricted to `https://` on github.com, gitlab.com and bitbucket.org.
  Repositories are capped at 200 MB / 20,000 files, and `.env`, keypairs, `*.pem` and symlinks
  are deleted from the checkout before anything reads it.
- **An API key on a reachable endpoint is spendable by anyone who finds it.** Set
  `TF_AI_DAILY_LIMIT` (the compose file defaults it to 50). One analysis costs roughly $0.03 on
  a single program and $0.36 on a 47-program monorepo at `claude-opus-5-5` / effort `high`.
  `GET /health` reports which provider resolved, never the key.

## Honest limits

- AI threat modeling is interpretation, not detection. Claude classifies and chains the
  analyzer's findings; it cannot add a vulnerability of its own, because every node and finding
  id it returns is checked against the static analysis and dropped if unknown
  (`backend/app/ai/validate.py`). What it drops is reported, not hidden.
- Without a key the **mock provider** runs instead. Its output is labelled `DEMO / MOCK DATA` in
  the UI and watermarked on every PDF page.
- If threat modeling fails, the analysis still returns its findings and sets `ai_error`. Static
  results never depend on the API being reachable.
- Five rules only. No arithmetic overflow, account closing/reinitialisation, or rent checks.
- Instructions generated by `macro_rules!` are invisible to the parser.
- False positives were tuned against four real repositories (`squads-protocol/v4` →
  0 findings, `drift-labs/protocol-v2`, `coral-xyz/anchor`,
  `solana-developers/program-examples`). Expect new patterns on others.
