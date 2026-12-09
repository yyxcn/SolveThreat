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

#### 2차 오탐 검증 — 감사받은 프로덕션 프로토콜 3개 추가 (2026-12-09)

감사를 통과한 코드에서 Finding이 쏟아지면 그게 오탐이다. 그 기준으로 측정했다.

| 레포 | 성격 | 전 | 후 | confirmed | needs_review |
|---|---|---|---|---|---|
| `squads-protocol/v4` | 감사 완료 멀티시그 | 22 | **0** | 0 | 0 |
| `drift-labs/protocol-v2` | 감사 완료 perp DEX | 407 | 89 | 54 | 35 |
| `coral-xyz/anchor` | 프레임워크 테스트 픽스처 | 172 | 114 | 76 | 38 |
| `solana-developers/program-examples` | 예제 모음 | 12 | 11 | 3 | 8 |
| **합계** | | **613** | **214** | **133** | **81** |

`coral-xyz/anchor`의 114건은 **전부 `tests/`·`examples/` 아래**다. 프레임워크가 자기 기능을
검증하려고 최소한으로 쓴 픽스처이고, 프로덕션 코드에서는 0건이다.

`drift-labs/protocol-v2`는 master에서 `#[program]` 모듈의 **instruction 245개가 전부 주석
처리**되어 있다(분석기 문제가 아니다). `Context<S>`를 받는 `handle_*` 함수로 핸들러를 찾도록
고쳐 본문 분석을 복구했다.

이번에 잡은 **오탐 원인 9개** (전부 수정):

1. **싱글톤 PDA를 다중 인스턴스로 오인** — `State: seeds = [b"drift_state"]`처럼 seed가 상수뿐이면 그 타입의 주소는 하나뿐이라 바꿔 끼울 계정이 존재하지 않는다. 다른 구조체에 `seeds`가 없어도 안전하다. (drift 138건)
2. **`has_one`을 PDA 검증으로 인정하지 않음** — `Account<T>` + `has_one = authority` + `authority: Signer`가 Anchor에서 대체를 막는 정석이다. (drift 61건)
3. **관계 검증이 반대쪽 계정에 있음** — `constraint = admin.key() == state.admin`이 `admin` 필드에 붙어 있는데 룰은 `state` 필드만 봤다. 구조체 전체의 제약을 본다.
4. **헬퍼 함수 검증을 못 읽음** — `constraint = is_stats_for_user(&user, &user_stats)?`. 내용을 읽을 수 없으면 "미검증"이라 단정하지 않는다.
5. **반대 방향 PDA 유도** — `constituent_target_base`가 `lp_pool.key()`로 유도되면 관계는 구조적으로 강제된다.
6. **authority 게이트 instruction** — state가 서명자에 묶여 있으면 외부인은 애초에 도달하지 못한다. 불일치는 관리자 자신의 실수지 공격이 아니다.
7. **`@ CustomError` 구문 파싱 실패 (추출기 버그)** — `has_one = multisig @ MultisigError::X`에서 값이 `multisig @ MultisigError::X`로 잡혀 **모든 `has_one` 비교가 실패**했다. Anchor에서 아주 흔한 문법이다.
8. **`impl <Accounts>::validate()` 미탐 (추출기 버그)** — Anchor의 `#[access_control(ctx.accounts.validate())]`는 검증을 impl 블록에 둔다. 핸들러 본문만 보면 전부 놓친다. `Function.impl_type`을 추가해 연결했다. **squads 22건이 0건이 된 주된 이유.**
9. **핸들러를 못 찾았는데 confirmed로 단정** — 본문을 읽지 못한 상태에서 "본문에 `is_signer` 검사가 없다"고 서술했다. 이제 `needs_review`로 내리고 서술도 바꾼다.

추가로 판정 기준 2개를 정리했다.

- **의도적 permissionless**: 쓰기 대상 계정이 전부 주소 고정(`seeds`/`address`/`has_one`/`init`)이면 호출자에게 선택의 여지가 없다. 서명이 없는 것은 설계(rent 회수, crank)지 인증 누락이 아니다.
- **`/// CHECK:` 주석**: Anchor는 unchecked 계정에 이 주석을 강제한다. 작성자가 "다른 곳에서 검증한다"고 명시한 것이다. 검증할 수 없으니 숨기지 않되 `confirmed`로 단정하지 않는다.

#### 1차 오탐 검증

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

### Phase 5 — AI 위협 모델링 ✅ (Claude 실연동)

`ai/claude.py` + `ai/workflow.py`. **LangGraph가 오케스트레이션, Claude 호출은 공식 `anthropic`
SDK**로 한다 — 구조화 출력(`output_config.format`), refusal fallback, 토큰 계측을 래퍼 뒤에
숨기지 않기 위해서다. 모델은 `claude-opus-5-5`, adaptive thinking, effort=high.

워크플로는 **2노드**다. `assess`(아키텍처 + STRIDE 위협) → `exploit`(공격 경로 + 위험 평가).
처음엔 4노드였는데 측정해보니 **출력 JSON 스키마가 프롬프트 캐시 프리픽스에 포함**된다.
스키마가 다른 호출은 서로의 캐시를 절대 읽지 못하고 쓰기 비용(1.25배)만 낸다:

| | 입력 단위 | 실측(program-examples) | 지연 |
|---|---|---|---|
| 4노드 + 캐싱 | 5.0 | $0.72 | 82초 |
| **2노드, 캐싱 없음** | **2.0** | **$0.36** | **61초** |

캐시를 켜둔 채 4노드로 두는 것이 가장 나쁜 조합이었다. 한 호출 안에서는 스키마 필드 순서가
추론 순서를 유지한다(architecture → threats, paths → risk).

측정 결과:

| 대상 | 호출 | 토큰(in/out) | 시간 | 결과 |
|---|---|---|---|---|
| vault-vulnerable | 2 | 13.2K / 6.1K | 58초 | 위협 4~5건, 경로 1~2건, risk=critical, dropped 0 |
| **vault-safe** | 2 | 4.4K / 0.6K | 10초 | **위협 0건**, risk=info. "program looks sound" 명시 |
| program-examples (47 프로그램) | 2 | 55.7K / 6.7K | 61초 | 위협 7건, 경로 1건, risk=high |

`vault-safe`에서 **위협을 지어내지 않는 것**이 AI 레이어의 오탐 테스트다. 모델이 스스로
"이 평가는 분석기가 검사하는 범위만 다루며 비즈니스 로직과 산술 정확성은 포함하지 않는다"는
한계까지 붙였다.

컨텍스트는 상한이 걸려 있다(Finding 60건, 노드 400개, 코드 근거 400자). 실측 최대 40K 토큰 —
1682노드 레포에서도 폭발하지 않는다. Finding이 참조하는 노드는 상한과 무관하게 먼저 들어간다.

#### Mock Provider (키 없이, 유지)
`ai/base.py`(Provider 인터페이스) · `mock.py`(STRIDE·공격경로·위험평가) · `validate.py`.
`validate.py`가 AI가 반환한 node_id/finding_id를 정적 분석 결과와 대조해 **없는 것은 버리고
버린 이유를 `dropped[]`에 남긴다** — UI에 "Rejected AI claims"로 표시된다.
키 없이 전 파이프라인을 돌릴 수 있어야 하므로 지운 게 아니라 남겼다. `TF_AI_PROVIDER=mock`.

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

### Phase 7 — 통합 ✅
전체 파이프라인 연결·오류 처리 완료. 공개 레포 **4개**로 end-to-end 검증(위 2차 오탐 검증 표).
UI는 브라우저에서 사용 확인했다.

## 미결 리스크

| 리스크 | 상태 |
|---|---|
| syn이 Anchor 매크로를 못 읽음 | **해소** (Phase 2에서 검증) |
| 룰 오탐 폭발 | **2차 해소** — 레포 4개에서 613→214건. squads(감사 완료)는 0건. 레포가 늘면 재발 가능 |
| `account_reads`가 불완전(`ctx.accounts.X`만 추적) | TF-002를 "실제 접근한 계정"으로만 한정해 회피 중. 정확도 개선 필요 |
| `macro_rules!`로 생성된 instruction 미탐 | 미검증. 실제 레포에서 확인 필요 |
| 모듈 간 동명 함수 구분 못 함 → 콜그래프 모호 | Phase 3 후반 |
| 대형 레포 성능 | 측정됨: 1414 파일 / 905 함수 → 2.0초. 그래프 1500노드는 브라우저가 느릴 수 있어 기본 "At risk only" |
| UI를 브라우저에서 눈으로 확인 안 함 | **해소** — 사용 확인 완료 |
| `impl` 검증 메서드를 어떤 instruction이 쓰는지 모름 | `access_control` 부착 여부를 보지 않고 impl 블록 전체를 신뢰한다. 호출되지 않는 `validate()`가 있으면 과억제된다 |
| 싱글톤 판정이 seed 토큰 문자열 휴리스틱 | 상수뿐인 seed를 싱글톤으로 본다. 같은 타입을 PDA가 아닌 주소에도 만드는 프로그램이면 뚫린다 |
| WeasyPrint 시스템 의존성(cairo/pango) 설치 | 미확인. Phase 6 전에 점검 |
