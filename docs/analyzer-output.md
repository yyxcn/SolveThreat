# Analyzer Output Schema

`tf-analyzer --path <repo>` 가 stdout에 내보내는 JSON. 정의는 `analyzer/src/model.rs`.
`backend/app/schemas.py`가 이 구조를 미러링한다 — **함께 수정**하고 `python3 scripts/check_analyzer.py`.

`schema_version: 1`

## 최상위

| 필드 | 타입 | 설명 |
|---|---|---|
| `schema_version` | int | 깨는 변경 시 증가 |
| `root` | string | 분석한 절대경로 (로그용. Finding엔 쓰지 않는다) |
| `is_anchor_workspace` | bool | 루트에 `Anchor.toml` 존재 |
| `crates[]` | CrateInfo | `[package]`가 있고 `src/`가 있는 크레이트만. anchor-lang 의존 크레이트가 먼저 |
| `programs[]` | ProgramInfo | `#[program]` 모듈 |
| `state_accounts[]` | StateAccount | `#[account]` 구조체 = 온체인 상태 |
| `accounts_structs[]` | AccountsStruct | `#[derive(Accounts)]` 구조체 = instruction별 Account 컨텍스트 |
| `functions[]` | Function | 모든 함수 (instruction + 헬퍼 + impl 메서드) |
| `parse_errors[]` | ParseError | 파싱 실패·초과 크기. **분석은 중단되지 않는다** |

## AccountEntry — 룰 엔진의 핵심 입력

| 필드 | 설명 |
|---|---|
| `name` / `line` | 필드명, 라인 번호 |
| `ty_raw` | 원본 타입 문자열 |
| `kind` | `Signer` / `Account` / `AccountInfo` / `UncheckedAccount` / `Program` / `SystemAccount` / `Sysvar` / `InterfaceAccount` / `AccountLoader` ... |
| `inner_ty` | `Account<'info, Vault>` → `"Vault"`. `Box<>`/`Option<>`는 벗겨서 분류 |
| `is_signer_type` | `kind == "Signer"` |
| `is_mut` / `is_init` | `mut` / `init`·`init_if_needed` 제약 |
| `has_account_attr` | `#[account(...)]` 존재 |
| `constraints[]` | 아래 |

### Constraint

`#[account(mut, seeds = [b"vault", authority.key().as_ref()], bump = vault.bump, has_one = authority)]`
→ 4개 Constraint. **`seeds = [...]` 안의 콤마는 분리자가 아니다** (syn이 그룹을 단일 TokenTree로 유지).

| 필드 | 값 예시 |
|---|---|
| `key` | `mut` · `seeds` · `bump` · `has_one` · `constraint` · `owner` · `address` · `token::authority` (공백 제거됨) |
| `value` | `[b"vault" , authority . key () . as_ref ()]` (토큰 사이 공백 있음. 비교 시 정규화 필요) |
| `raw` | 세그먼트 원문 |

`#[account]`(인자 없음)이면 `constraints` 는 빈 배열, `has_account_attr`은 true.

## Function

| 필드 | 설명 |
|---|---|
| `name` / `file` / `line` / `end_line` | `end_line`은 본문 블록 끝 — code_evidence 슬라이싱용 |
| `module_path` | `vault`, `vault::inner` |
| `is_instruction` | `#[program]` 모듈 직속 함수 |
| `program` / `ctx_type` | 프로그램명 / `Context<Withdraw>` → `"Withdraw"` |
| `params[]` / `return_ty` | |
| `calls[]` | `{callee, line, is_cpi}`. 메서드 호출은 메서드명만 |
| `macros[]` | `require!`, `require_keys_eq!`, `assert!` ... **수동 검증을 인정하기 위해 필수.** 식/문 양쪽 위치 모두 수집 |
| `account_reads[]` | `ctx.accounts.<X>` 로 실제 접근한 Account 이름 |

## 알려진 한계

| 한계 | 영향 | 언제 고칠지 |
|---|---|---|
| `is_cpi`가 이름 기반(`invoke`/`cpi`/`CpiContext` 포함 여부) | CPI 오탐/미탐 가능 | 룰이 호출 대상 크레이트를 요구할 때 |
| `calls[]`에 `Ok`, `clone`, `to_account_info` 등 노이즈 포함 | 그래프가 지저분 | `graph.py`에서 필터 (분석기는 원시 근거 유지) |
| `macro_rules!`로 생성된 코드는 보이지 않음 | 매크로 생성 instruction 미탐 | 실제 레포에서 발생하면 |
| 모듈 간 호출 대상 미해결 (동명 함수 구분 못 함) | 콜그래프 엣지 모호 | Phase 3 후반, 모듈 경로 기반 해석 추가 |
| `#[cfg(...)]` 분기 무시 — 모든 분기를 수집 | 비활성 코드도 분석 대상 | 오탐이 실제로 보고되면 |

## 실측 예시

`samples/vault-vulnerable` 결과 요약:
- programs: `vault` (id `Vau1t1111...`), instructions 5개
- state_accounts: `Vault`, `Config`
- `Withdraw.vault_signer` → `kind=UncheckedAccount`, 제약 없음
- `Withdraw.vault` → 제약 `{mut}` 만. `seeds`/`bump`/`has_one` 없음
- `emergency_drain` → `invoke` 호출 `is_cpi=true`
