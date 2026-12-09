# Roadmap

## 완료

### Phase 0 — 환경·설계
- 툴체인 확인: Rust 1.94 / Python 3.15 / Node 24 / anchor-cli 0.32.1 / solana-cli 3.1.12
- 아키텍처, 스키마, ID 규칙 확정 → `CLAUDE.md`, `docs/`

### Phase 2 — 샘플 + AST 추출 ✅ (Phase 1보다 먼저 진행)
Phase 1(프런트/백엔드 스캐폴드)보다 앞세운 이유: 프로젝트 최대 리스크가 "syn이 Anchor
매크로 코드를 읽는가"였고, 실패하면 이후 전 설계가 바뀐다. **검증 완료 — 읽는다.**

- `samples/vault-vulnerable` — 의도적 취약 Anchor 프로그램 (158줄, instruction 5개)
- `samples/vault-safe` — 동일 기능 안전 버전 (오탐 대조군)
- `analyzer/` Rust CLI (`tf-analyzer`) — syn 2 기반
  - `#[program]` 모듈 + instruction 목록 + `declare_id!`
  - `#[derive(Accounts)]` 구조체 + 필드별 Anchor 타입 분류 (`Box`/`Option` 벗김)
  - `#[account(...)]` 제약 파싱 — `seeds = [...]` 내부 콤마 보존, `token::authority` 같은 경로형 키
  - `#[account]` 상태 구조체 + 필드
  - 콜그래프 (`calls[]`, `is_cpi`), `ctx.accounts.*` 접근 추적
  - `require!` 등 수동 검증 매크로 (식/문 양쪽 위치)
  - `parse_errors[]` — 파일 하나가 깨져도 중단하지 않음
- `scripts/check_analyzer.py` — JSON 계약 회귀 테스트 (전부 통과)

### Phase 3 — 보안 룰 엔진 ✅
`analyzer/src/rules.rs` (약 560줄). 룰 5종 구현.

| 측정 | 결과 |
|---|---|
| `samples/vault-vulnerable` | 9건 탐지 (critical 3, high 6) — 의도한 취약점 전부 |
| `samples/vault-safe` | **0건** — 오탐 없음 |
| `solana-developers/program-examples` (47 프로그램 / 110 instruction) | 12건 (confirmed 7, needs_review 5), 0.19초 |

실제 레포를 돌려 잡은 **오탐 원인 5개** (전부 수정 완료, 174건 → 12건):

1. `Mint`/`TokenAccount` 같은 SPL 외부 타입을 프로그램 상태로 오인 → PDA 추론을 **자기 크레이트가 선언한 상태 타입**으로 한정
2. `associated_token::*` / `token::*` / `mint::*` 제약이 주소를 고정하는 것을 인정하지 않음
3. **한 필드에 `#[account]`가 여러 개** 붙으면 첫 번째만 파싱 (`extract.rs` 버그) → `seeds`를 놓쳐 PDA를 미검증으로 오판
4. **`has_one`이 여러 개**일 때 첫 번째만 비교 → escrow의 `has_one = maker, has_one = token_mint_a`를 미검증으로 오판
5. **크레이트 간 동명 구조체 충돌** — 47개 프로그램에 `Withdraw`가 여럿 있어 엉뚱한 함수와 짝지어짐 → 모든 조회를 `(crate, name)` 키로 분리

4·5는 룰 엔진이 아니라 **추출기 버그**였고, 실제 레포 없이는 발견 불가능했습니다.

판정 지점 재설계: TF-001을 "계정별 이름 추측"에서 **"이 instruction에 서명하는 계정이 하나도 없다"**는 구조적 사실로 바꿨습니다. 훨씬 정확하고 노이즈가 적습니다.

### Phase 1 — 백엔드 ✅
`schemas.py`(통합 Pydantic) · `repo.py`(clone·크기제한·민감파일 삭제) · `analyzer.py`(Rust 브리지)
· `main.py`(FastAPI 5라우트, 백그라운드 분석, 인메모리 스토어).

### Phase 4 — 그래프 시각화 ✅
`graph.py`가 AST를 Node/Edge로 변환, React Flow로 렌더.
- 노드 10종 / 엣지 10종, 타입별 색·아이콘
- 검색, 타입 필터, "At risk only", 줌·드래그·미니맵
- 노드 클릭 → 상세 패널(속성·관계·Finding)
- **Finding ↔ 노드 양방향 연결** — Finding을 열면 해당 노드만 점등
- `origin="ai"`는 점선 렌더로 정적 분석과 구분
- 노드 상한 1500. **Finding이 참조하는 노드는 상한과 무관하게 항상 포함**(안 그러면 가장 중요한 노드가 먼저 잘림)

### Phase 5 — AI 위협 모델링 ✅ (Mock)
`ai/base.py`(Provider 인터페이스) · `mock.py`(STRIDE·공격경로·위험평가) · `validate.py`.
`validate.py`가 AI가 반환한 node_id/finding_id를 정적 분석 결과와 대조해 **없는 것은 버리고
버린 이유를 `dropped[]`에 남긴다** — UI에 "Rejected AI claims"로 표시된다.
LangGraph·Claude 연동은 미구현(인터페이스만 준비).

## 남은 작업

### Phase 6 — Audit Report ✅
`report/template.html.j2`(296줄) + `builder.py`. 11개 섹션, A4, 페이지 번호, 심각도 배지,
코드 근거 블록. `GET /api/analysis/{id}/report.pdf`(다운로드) · `report.html`(브라우저 인쇄용).
Mock이면 **표지 배너 + 전 페이지 상단 워터마크 + 5·6·8절 개별 경고**.
WeasyPrint가 없는 호스트에서는 503과 함께 HTML 경로를 안내한다 — PDF가 안 돼도 보고서는 나온다.
측정: vault-vulnerable 11페이지 83KB.

### Phase 8 — 배포 준비 ✅
- `Dockerfile` — Rust 빌더 스테이지 + Python 런타임(pango/cairo 포함), 비루트 유저, healthcheck
- `frontend/Dockerfile` — Next standalone
- `docker-compose.yml`, `.env.example`, `README.md`
- **`config.py`로 설정 일원화** — CORS 오리진, 동시 실행 수, DB 경로, 분석기 경로 전부 환경변수
- **`store.py` SQLite 영속화** — 인메모리 dict는 재시작 시 소실되고 워커가 2개 이상이면 깨진다
- **동시 실행 제한**(`TF_MAX_CONCURRENT`) — clone+파싱은 무거워서 무제한이면 호스트가 고갈된다

미검증: 이 머신에 Docker가 없어 **이미지 빌드를 실행해보지 못했다.** Rust 스테이지가 쓰는
`cargo build --release --locked`는 격리된 복사본에서 따로 검증했다.

### Phase 7 — 통합 (부분 완료)
전체 파이프라인 연결·오류 처리 완료. 공개 레포 **1개**로 end-to-end 검증
(`solana-developers/program-examples`: clone→1414 파일→키페어 3개 제외→47 프로그램→12건→2.0초).
남은 것: 레포 2~3개 추가 검증, UI 브라우저 실사용 확인.

## 미결 리스크

| 리스크 | 상태 |
|---|---|
| syn이 Anchor 매크로를 못 읽음 | **해소** (Phase 2에서 검증) |
| 룰 오탐 폭발 | **1차 해소** — 실제 레포 1개에서 174→12건. 레포가 늘면 재발 가능 |
| `account_reads`가 불완전(`ctx.accounts.X`만 추적) | TF-002를 "실제 접근한 계정"으로만 한정해 회피 중. 정확도 개선 필요 |
| `macro_rules!`로 생성된 instruction 미탐 | 미검증. 실제 레포에서 확인 필요 |
| 모듈 간 동명 함수 구분 못 함 → 콜그래프 모호 | Phase 3 후반 |
| 대형 레포 성능 | 측정됨: 1414 파일 / 905 함수 → 2.0초. 그래프 1500노드는 브라우저가 느릴 수 있어 기본 "At risk only" |
| UI를 브라우저에서 눈으로 확인 안 함 | HTTP 200·빌드 통과만 확인. 레이아웃 깨짐 가능 |
| WeasyPrint 시스템 의존성(cairo/pango) 설치 | 미확인. Phase 6 전에 점검 |
