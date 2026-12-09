# CLAUDE.md

## Project Overview

**SolveThreat** — GitHub Repository URL을 입력받아 Solana/Anchor 프로그램을 정적 분석하고,
보안 관계를 Knowledge Graph로 시각화한 뒤 Security Audit Report(PDF)를 생성하는 플랫폼.

단순 취약점 스캐너가 아니다. 목표는 **프로그램의 Account 관계와 권한 구조를 보안 관점에서
정확히 드러내는 것**이다. 예쁜 대시보드보다 분석 정확도가 우선이다.

파이프라인: `GitHub URL → Clone → Rust/Anchor AST 추출 → 보안 룰 → Graph → AI 위협모델 → PDF`

AI 레이어는 두 가지를 한다. **해석**(Opus: 정적 Finding을 STRIDE·공격경로로 묶음)과
**탐지**(Haiku: 정적 룰이 못 보는 클래스를 소스에서 직접 읽음). 후자의 출력은 Finding이
아니라 Observation이고, 절대 합산하지 않는다 — Critical Rule 4b.

## Critical Rules

1. **분석 대상 코드는 절대 실행하지 않는다.** 빌드·테스트·`cargo run` 금지. 소스를 *읽기만* 한다.
2. **근거 없는 Finding을 만들지 않는다.** 모든 Finding은 `file` + `line` + `code_evidence`가 있어야 한다. 비어 있으면 Finding이 아니다.
3. **패턴이 없다는 이유만으로 취약점 판정 금지.** Anchor 타입(`Signer`), `#[account(...)]` 제약(`has_one`, `seeds`, `constraint`), 그리고 본문의 수동 검증(`require!`, `require_keys_eq!`)을 **모두** 확인한 뒤 판정한다.
4. **정적 분석 결과와 AI 추론을 섞지 않는다.** 모든 노드·엣지·Finding은 `origin: static | ai`를 가진다. UI는 `static`을 실선, `ai`를 점선으로 렌더한다.
4b. **AI가 소스를 직접 읽고 낸 것은 `Finding`이 아니라 `Observation`이다.** Finding은 감사받은 레포에서 억제 조건을 검증한 룰의 출력이고, Observation은 모델의 읽기다. **Finding 개수에 절대 합산하지 않는다.** 모든 Observation은 `quote`를 갖고, `validate.py`가 분석한 소스에 그 문자열이 실제로 있는지 대조해 없으면 버린다. severity 상한은 `medium`.
5. **AI는 새 노드 ID를 발명할 수 없다.** AI가 반환한 `node_ids`가 정적 분석 결과에 없으면 파이프라인이 버린다. 검증은 `backend/app/ai/validate.py`에서 한다.
6. **API Key와 설정을 코드에 넣지 않는다.** 전부 `app/config.py`를 통한 환경변수. `.env`는 `.gitignore`에 있다. 새 설정이 필요하면 `config.py`와 `.env.example` 양쪽에 추가한다.
6b. **AI 실패가 정적 분석 결과를 죽이지 않는다.** 위협 모델링이 실패하면 `ai_error`에 담고 Finding은 그대로 내보낸다. 또 **키가 붙은 API는 누구나 돈을 쓸 수 있으므로** 유료 호출은 `TF_AI_DAILY_LIMIT`로 하루 단위 상한을 둔다(`store.claim_ai_slot`, 원자적).
7. **민감 파일은 분석과 AI 전송에서 제외한다.** `.env*`, `*.pem`, `*id.json`, `*keypair*`, `secrets*`. 제외 목록은 `backend/app/repo.py` 한 곳에만 둔다.
8. **Mock AI 결과물에는 `DEMO / MOCK DATA` 표시를 반드시 넣는다.** `data_source="mock"`이면 UI 배너와 PDF 워터마크가 강제된다.
9. **스키마는 두 곳에 있다.** `analyzer/src/model.rs`와 `backend/app/schemas.py`. **반드시 함께 수정**하고 `scripts/check_analyzer.py`를 돌린다.
10. 기존 파일을 함부로 삭제·덮어쓰지 않는다.

## Architecture

```markdown
Solana-Busan/
├── analyzer/                       # Rust — 정적 분석 엔진 (syn 기반). 유일한 "사실" 공급원
│   ├── Cargo.toml
│   └── src/
│       ├── main.rs                 # CLI: --path <repo> → JSON stdout, 파일 크기 제한
│       ├── model.rs                # 출력 스키마 (schemas.py와 미러링)
│       ├── project.rs              # Cargo.toml/Anchor.toml 탐색, 레포 상대경로 변환
│       ├── extract.rs              # syn Visitor: #[program]·#[derive(Accounts)]·제약·콜그래프
│       └── rules.rs                # 보안 룰 엔진 6종 (TF-001~006)
│
├── backend/                        # Python (FastAPI)
│   ├── pyproject.toml
│   └── app/
│       ├── main.py                 # API 라우트 · 백그라운드 분석 · 동시 실행 제한
│       ├── config.py               # 환경변수 전담. 설정은 전부 여기로
│       ├── store.py                # SQLite 영속 스토어 (재시작·멀티워커 대응)
│       ├── schemas.py              # Pydantic 통합 스키마 — 단일 진실 공급원
│       ├── repo.py                 # git clone, 크기 제한, 민감파일 삭제
│       ├── analyzer.py             # tf-analyzer subprocess 호출 + JSON 파싱
│       ├── graph.py                # AST → GraphNode/GraphEdge (origin="static")
│       ├── ai/
│       │   ├── base.py             # Provider 인터페이스 (교체 가능)
│       │   ├── mock.py             # Mock AI Provider (API Key 없이 전 파이프라인 테스트)
│       │   ├── claude.py           # Claude 클라이언트(구조화 출력·refusal fallback) + Provider
│       │   ├── workflow.py         # LangGraph 3노드: (assess ∥ discover) → exploit
│       │   ├── source.py           # discover에 넘길 프로그램 소스 수집 (토큰 예산 강제)
│       │   └── validate.py         # AI 출력 검증 — 없는 ID 거부, 인용문은 소스 대조
│       └── report/
│           ├── builder.py          # Jinja2 렌더 · PDF 생성 (없으면 HTML로 degrade)
│           └── template.html.j2    # 12개 섹션 감사 보고서 (8장은 AI 관찰, Finding과 분리)
│
├── frontend/                       # Next.js + TypeScript + Tailwind
│   └── src/
│       ├── app/                    # / (대시보드), /report
│       ├── components/graph/       # React Flow — 커스텀 노드/엣지, 필터, 상세 패널
│       ├── components/findings/    # Finding 리스트 + 코드 근거
│       └── lib/types.ts            # schemas.py에서 파생
│
├── samples/                        # 분석기의 정답지
│   ├── vault-vulnerable/           # 의도적 취약 Anchor 프로그램 (탐지 대상)
│   └── vault-safe/                 # 동일 기능 안전 버전 (오탐 대조군) ← 이게 더 중요
│
├── Dockerfile                      # analyzer(Rust) + backend 단일 이미지
├── frontend/Dockerfile             # Next.js standalone
├── docker-compose.yml              # 로컬 개발 (포트 2개, CORS 필요)
├── deploy/                         # 공개 서버 배포 (Caddy 단일 오리진, HTTPS 자동)
│   ├── docker-compose.prod.yml
│   ├── Caddyfile
│   ├── .env.example
│   └── provision.sh                # Ubuntu 한 대를 배포 상태로 (Oracle A1 기준)
├── .env.example                    # 모든 설정 변수
├── scripts/
│   ├── dev.sh                      # 로컬 전체 기동
│   └── check_analyzer.py           # 분석기 JSON 계약 + Finding 회귀 테스트
└── docs/
```

데이터는 한 방향으로만 흐른다. AI는 그래프를 다시 만들지 않고, 이미 존재하는 노드에
`origin="ai"` 엣지만 덧붙인다. Critical Rule 5가 구조로 보장되는 지점이다.

## Tech Stack

| 레이어 | 기술 | 비고 |
|---|---|---|
| 정적 분석 | Rust 1.94 · `syn` 2 (full/visit/extra-traits) · `proc-macro2` span-locations | 라인 번호에 span-locations 필수 |
| | `walkdir` · `toml` · `clap` · `serde_json` | |
| 백엔드 | Python 3.15 · FastAPI · Pydantic v2 | |
| AI | Provider 인터페이스 · Mock(키 없이) · **LangGraph + Claude API** | 공식 `anthropic` SDK 직접 호출. LangGraph는 오케스트레이션 전담 |
| | 해석: `claude-opus-5-5` (assess, exploit) | 정적 Finding을 STRIDE·공격경로로 묶는다 |
| | 탐지: `claude-haiku-5-5` (discover) | 소스를 직접 읽는다. 입력이 30배 싸고 품질은 대조쌍에서 동등 |
| 프런트 | Next.js(App Router) · TypeScript · Tailwind · `@xyflow/react` · lucide-react | |
| 보고서 | Jinja2 → WeasyPrint | |
| 그래프 분석 | NetworkX | 공격 경로 탐색이 필요한 Phase 5에 도입. 그 전엔 미사용 |

도입하지 않은 것: Semgrep(Rust 매크로를 구조적으로 못 읽는다. `syn` AST가 더 정확),
Auditware/radar(템플릿 36종이지만 감사받은 레포에서 15건 대 우리 0건. `docs/tool-evaluation.md` 실측).
Docker는 `docker compose up --build` 한 줄로 전 경로(clone·분석·AI·PDF) 검증 완료.

## Build & Test Commands

```bash
# 정적 분석기
cd analyzer && cargo build --release
./analyzer/target/release/tf-analyzer --path samples/vault-vulnerable --summary   # 사람이 읽는 요약
./analyzer/target/release/tf-analyzer --path samples/vault-vulnerable --pretty    # 전체 JSON

# 분석기 계약 테스트 (스키마 변경 시 반드시)
python3 scripts/check_analyzer.py

# 전체 기동 (권장)
./scripts/dev.sh                            # analyzer 빌드 → 테스트 → api :8000 → web :3000

# 개별
cd backend && .venv/bin/uvicorn app.main:app --reload --port 8000   # .env를 config.py가 읽는다
# AI 레이어만 단독 확인 (서버 없이)
cd backend && .venv/bin/python -c "
from app import analyzer, graph; from app.ai.base import get_provider
sa=analyzer.run('../samples/vault-vulnerable'); print(get_provider().threat_model(sa, graph.build(sa)).risk)"
cd frontend && pnpm install && pnpm dev     # :3000
cd frontend && pnpm lint && pnpm build

# 배포
docker compose up --build                   # web :3000, api :8000
```

macOS에서 PDF를 만들려면 `brew install pango` 후
`DYLD_FALLBACK_LIBRARY_PATH=/opt/homebrew/lib`가 필요하다. `scripts/dev.sh`가 처리한다.
Docker 이미지에는 포함되어 있다.

## Domain Context

Solana 프로그램은 상태를 갖지 않는다. 모든 데이터는 외부에서 **Account로 주입**되고,
프로그램은 받은 Account가 진짜 자기 것인지 **직접 검증해야 한다**. 이 검증 누락이 Solana
취약점의 대부분이다. 분석의 초점은 "코드가 무엇을 하는가"가 아니라 **"무엇을 검증하지 않는가"**다.

- **Signer** — 트랜잭션에 서명한 지갑. `Signer<'info>`면 Anchor가 서명을 보장한다. `AccountInfo`/`UncheckedAccount`면 보장이 없다.
- **PDA (Program Derived Address)** — seeds + program_id로 유도되는 주소. `seeds` + `bump` 제약이 없으면 공격자가 임의 계정을 끼워 넣을 수 있다.
- **Owner check** — Account의 소유 프로그램 확인. `Account<'info, T>`는 Anchor가 자동 검증, `UncheckedAccount`는 전혀 안 한다.
- **has_one** — `vault.authority == authority.key()` 같은 계정 간 관계 검증.
- **CPI (Cross-Program Invocation)** — 다른 프로그램 호출. 대상 program_id를 검증하지 않으면(Arbitrary CPI) 공격자가 악성 프로그램을 지정할 수 있다.

구현된 룰 6종: Missing Signer Check · Missing Owner Check · PDA Validation Failure ·
Account Relationship Validation · Arbitrary CPI · Unchecked Close Target.
정의는 `docs/security-rules.md`.

**룰을 추가할 때의 게이트**(`docs/tool-evaluation.md`의 측정이 세운 기준):
감사받은 레포 4개(anchor · drift · squads · program-examples)에서 나오는 건이 전부
사람 검증을 통과해야 하고, `samples/vault-vulnerable`에서 탐지되며 `samples/vault-safe`에서
탐지되지 않아야 한다. TF-007(duplicate mutable accounts)은 이 게이트에서 탈락해 삭제했다 —
최신 Anchor가 그 검사를 직접 수행한다(`#[account(mut, dup)]`가 예외 선언 문법).

## Coding Conventions

- **Rust**: `cargo fmt` 기본. 분석기는 절대 `panic!`하지 않는다 — 파싱 실패는 `parse_errors[]`에 담고 계속 진행한다. 레포 하나가 깨져서 전체 분석이 죽으면 안 된다.
- **Python**: 타입 힌트 필수. 모든 API 경계는 Pydantic 모델. `dict` 반환 금지.
- **TypeScript**: `any` 금지. 분석 결과 타입은 `lib/types.ts` 한 곳에서만 정의.
- **경로**: 분석 결과의 모든 `file`은 **레포 상대경로**. 절대경로를 저장하면 clone 삭제 후 Finding이 무효가 되고 로컬 경로가 유출된다.
- **주석**: 코드가 못 보여주는 *이유*만 한 줄. 동작 설명 금지.
- **한계가 있는 구현**: `// shortcut: <한계>, <언제 고칠지>` 형식으로 남긴다. `/ponytail-debt`로 회수한다.
- 커밋 메시지는 한국어 또는 영어, 명령형 한 줄.

## Key Patterns

**1. 신뢰 경계는 JSON 한 번** — `analyzer`(Rust)와 `backend`(Python)는 stdout JSON으로만 통신한다. Python은 Rust 코드를 재파싱하지 않고, Rust는 네트워크를 모른다.

**2. ID 규칙 = 전 시스템의 조인 키** — 그래프·Finding·PDF가 같은 ID로 연결된다.
```
fn:<file>::<fn>              함수
ix:<program>::<name>         Instruction
acct:<file>::<Struct>.<f>    Account 필드
pda:<file>::<Struct>.<f>     PDA
finding:<RULE_ID>-<nnn>      Finding
```

**3. origin / confidence 2축 분리**
- `origin`: `static`(코드 근거 확인) vs `ai`(추론) — **누가 말했나**
- `confidence`: `confirmed` / `likely` / `needs_review` — **얼마나 확실한가**

**4. 오탐 방지는 "안전 샘플"로 검증한다** — 룰을 추가하면 `samples/vault-vulnerable`에서 탐지되고 `samples/vault-safe`에서 **탐지되지 않는지** 둘 다 확인한다. 후자가 더 중요하다.

**5. AI Provider 교체** — `ai/base.py`의 인터페이스만 지키면 mock ↔ claude 교체에 호출부 수정이 없다.

## Reference Docs

- `docs/architecture.md` — 시스템 구조 다이어그램(Mermaid), 모듈 책임, 데이터 흐름
- `docs/analyzer-output.md` — Rust 분석기 JSON 스키마 (실측 예시 포함)
- `docs/graph-schema.md` — Node/Edge 타입, ID 규칙, 렌더링 규칙
- `docs/security-rules.md` — 보안 룰 6종 정의, 탐지 조건, **오탐 방지 조건**
- `docs/roadmap.md` — Phase별 진행 상황과 남은 작업
- `docs/tool-evaluation.md` — 기존 도구(sec3 / Trident / radar) 실측 평가와 자체 룰을 쓰는 이유
- `docs/deploy.md` — 공개 서버 배포. `deploy/`는 Caddy로 단일 오리진을 만들어 CORS와
  빌드 타임 API URL 문제를 없앤다. 로컬 개발용 `docker-compose.yml`과 별개다

---

## Trigger Keywords

| 키워드 | 동작 |
|---|---|
| `분석기 테스트` | `cd analyzer && cargo build --release && python3 scripts/check_analyzer.py` |
| `샘플 분석` | 분석기를 `samples/vault-vulnerable`에 돌려 `--pretty` 출력 |
| `오탐 체크` | 두 샘플 모두 분석해 vulnerable 탐지 / safe 미탐지 대조 |
| `전체 실행` | `./scripts/dev.sh` |
| `보고서 확인` | 샘플 분석 → `report.pdf` 내려받아 페이지 렌더까지 확인 |
| `스키마 동기화` | `model.rs` ↔ `schemas.py` ↔ `lib/types.ts` 3곳 차이 점검 후 보고 |
