# Security Rules

6종. 각 룰은 **탐지 조건**과 **오탐 방지 조건(Anchor가 이미 보장하는 것)**을 쌍으로 갖는다.
룰 추가 시 `samples/vault-vulnerable`에서 탐지 + `samples/vault-safe`에서 **미탐지**를 둘 다 확인한다.

공통 판정 재료 — `AccountEntry.kind`, `constraints[]`, 같은 instruction 함수의 `macros[]`(수동 검증), `account_reads[]`.

---

> 아래는 설계 시점 정의다. **구현에서 확정된 변경**은 각 룰의 "구현 메모"를 따른다.

## TF-001 · Missing Signer Check — High

권한을 뜻하는 Account가 서명을 요구하지 않음.

**탐지**: instruction의 Account 중, 이름이 권한을 암시(`authority`, `admin`, `owner`, `payer`, `signer`, `*_authority`)하거나 상태 구조체의 권한 필드와 `has_one`으로 연결되는데,
`kind`가 `Signer`가 아니고, `#[account(signer)]` 제약도 없고, 함수 본문에 `*.is_signer` 검증(`require!`/`assert!`)도 없는 경우.

**오탐 방지**
- `kind == "Signer"` → Anchor가 서명 보장. 판정 안 함
- `#[account(signer)]` 제약 존재 → 보장됨
- 본문에 `require!(x.is_signer, ..)` 또는 `require_keys_eq!(x.key(), state.authority)` + 그 키가 Signer → 수동 검증 인정 (`confidence: likely`로 낮춤)
- `Program<'info, T>`, `Sysvar`, `system_program`, `token_program`, `rent`, `associated_token_program` → 서명 대상 아님. 제외

**구현 메모** — 판정 지점을 둘로 쪼갰다.
- **TF-001a (instruction 단위, High/confirmed)**: 구조체 전체에 `Signer`도 `#[account(signer)]`도 없고, 본문에 `is_signer` 검증도 없는데 상태를 변경하거나 CPI를 수행 → 1건 보고. 이름 휴리스틱이 아닌 **구조적 사실**이라 가장 강하다.
- **TF-001b (계정 단위, Medium/needs_review)**: 서명자는 있는데 authority 이름의 unchecked 계정이 따로 있음 → Anchor에선 보통 CPI용 PDA authority라서 **확정 판정하지 않는다**.
- `seeds` 또는 `associated_token::*` 류가 있으면 프로그램이 유도한 주소 → TF-001b 제외
- `transfer_hook` / `fallback` instruction은 다른 프로그램이 호출하므로 서명자가 존재할 수 없다 → 제외
- 이름 패턴에서 `payer`와 `*_signer`를 **뺐다**: `payer`는 Anchor가 system program CPI로 서명을 강제하고, `*_signer`는 관례상 PDA다.

---

## TF-002 · Missing Owner Check — High

Account의 소유 프로그램을 검증하지 않음.

**탐지**: `kind`가 `AccountInfo` 또는 `UncheckedAccount`이고, `owner`/`address`/`constraint` 제약이 없고, 본문에 `owner` 비교도 없는데, 해당 Account를 **읽거나 쓰는**(`account_reads`에 포함) 경우.

**오탐 방지**
- `Account<'info, T>` / `InterfaceAccount` / `AccountLoader` → Anchor가 discriminator + owner 자동 검증. **절대 판정 안 함**
- `Signer` → 소유자 개념이 다름. 제외
- `#[account(owner = X)]` 또는 `#[account(address = X)]` → 명시 검증됨
- `Program<'info, T>` → program_id 자동 검증
- `UncheckedAccount`인데 `account_reads`에 없음 → 미사용. `severity: low`, `confidence: needs_review`

**구현 메모**
- `seeds`가 있으면 주소가 유도로 고정됨 → 제외
- `init`이면 이 프로그램이 생성하므로 소유자가 자신 → 제외
- `associated_token::*` / `token::*` / `mint::*` → Anchor가 주소를 유도 → 제외
- **`account_reads`에 없는 계정은 보고하지 않는다.** 접근 추적(`ctx.accounts.X`)이 불완전해서, 그걸 근거로 한 low/needs_review는 노이즈였다 (실제 레포에서 33건 전부 오탐)

**탐지 결과**: `Withdraw.destination`, `Withdraw.vault_signer`

---

## TF-003 · PDA Validation Failure — Critical

PDA로 쓰이는 Account에 유도 검증이 없음.

**탐지**: Account가 PDA로 취급되는데(같은 프로그램의 다른 instruction에서 `seeds`를 가짐 / 이름이 PDA 패턴 / CPI authority로 사용됨) `seeds` 제약이 없는 경우. 또는 `seeds`는 있으나 `bump`가 없는 경우.

**오탐 방지**
- `seeds` + `bump` 모두 존재 → 검증됨
- `seeds` + `bump = <expr>` → 저장된 bump 사용. 정상 (canonical bump 재검증)
- 본문에 `Pubkey::find_program_address` / `create_program_address` 호출 후 `require_keys_eq!` → 수동 검증 인정
- 사용자 지갑, mint, `token_program` 등 PDA가 아닌 Account → 제외

**근거 강도**: **같은 프로그램 내 다른 instruction이 같은 Account 타입에 `seeds`를 쓰고 있다**는 것이 가장 강한 근거다. `Deposit.vault`는 `seeds`가 있는데 `Withdraw.vault`는 없다 → 명백한 불일치.

**구현 메모**
- **PDA 추론은 자기 크레이트가 `#[account]`로 선언한 상태 타입에만 적용한다.** `Mint`/`TokenAccount` 같은 SPL 타입에 적용하면 오탐이 폭발한다 (실제 레포에서 95건)
- `associated_token::*` 류가 있으면 Anchor가 주소를 유도 → 제외
- 동명 상태 타입이 여러 크레이트에 있을 수 있으므로 비교는 `(crate, type)` 단위

**탐지 결과**: `Withdraw.vault`, `EmergencyDrain.vault`

---

## TF-004 · Account Relationship Validation — High

두 Account 사이의 소유/권한 관계를 검증하지 않음.

**탐지**: 상태 구조체(`state_accounts`)에 `Pubkey` 필드가 있고(`authority`, `admin`, `owner`, `mint`, `vault`), 같은 instruction에 그 이름의 Account가 함께 존재하는데, `has_one` / `constraint` / 본문 `require_keys_eq!` 중 어느 것도 둘을 연결하지 않는 경우.

**오탐 방지**
- `#[account(has_one = authority)]` → 검증됨
- `#[account(constraint = vault.authority == authority.key())]` → 검증됨
- 본문 `require_keys_eq!(ctx.accounts.vault.authority, ctx.accounts.authority.key())` → 인정
- `seeds`에 상대 Account의 key가 들어가 있음 (`seeds = [b"vault", authority.key().as_ref()]`) → **PDA 유도가 관계를 강제한다. 판정 안 함**

**구현 메모**
- `has_one`은 **여러 번 선언될 수 있다**(`has_one = maker, has_one = token_mint_a`). 전부 비교해야 한다 — 첫 번째만 보면 오탐
- `init` 계정은 방금 생성되므로 관계를 검증할 대상이 없다 → 제외

**탐지 결과**: `Withdraw.vault`, `UpdateConfig.config`

---

## TF-005 · Arbitrary CPI — Critical

호출 대상 프로그램을 검증하지 않고 CPI를 수행.

**탐지**: 함수에 `is_cpi` 호출이 있고, 대상 program account의 `kind`가 `AccountInfo`/`UncheckedAccount`이며, `address` 제약도 본문의 `require_keys_eq!(program.key(), KNOWN_ID)`도 없는 경우.

**오탐 방지**
- `Program<'info, Token>` 등 타입 지정 → program_id 자동 검증
- `#[account(address = known::ID)]` → 검증됨
- `CpiContext::new(token_program.to_account_info(), ..)` 에서 `token_program`이 `Program<'info, Token>` → 안전
- 본문에 `require_keys_eq!` / `require!(x.key() == ID)` → 인정

**탐지 결과**: `emergency_drain` (`target_program: AccountInfo`로 `invoke`)

---

## Severity / Confidence 기준

| Confidence | 의미 | 조건 |
|---|---|---|
| `confirmed` | 코드에서 확인된 누락 | AST에 검증 요소가 전혀 없음 |
| `likely` | 누락으로 보이나 간접 보호 가능 | 수동 검증 흔적이 있으나 완전하지 않음 |
| `needs_review` | 추가 검증 필요 | 휴리스틱(이름 패턴)만으로 판정 |

`needs_review`는 UI와 보고서에서 **확인된 취약점과 분리 표시**한다 (Critical Rule 2·3).

---

## 전 룰 공통 억제 조건

개별 룰 조건보다 먼저 적용된다. 전부 감사받은 프로덕션 레포에서 오탐을 확인하고 추가했다
(근거와 수치는 `docs/roadmap.md` 2차 오탐 검증).

| 조건 | 적용 룰 | 왜 안전한가 |
|---|---|---|
| **상수 seed PDA (싱글톤)** | TF-003 | `seeds = [b"drift_state"]`처럼 seed에 계정 키나 인자가 없으면 그 타입의 주소는 하나뿐이다. 바꿔 끼울 두 번째 계정이 존재하지 않는다 |
| **`has_one`** | TF-003 | `Account<T>` + `has_one = authority` + `authority: Signer`가 Anchor에서 계정 대체를 막는 정석이다 |
| **구조체 전체의 관계 제약** | TF-003 · TF-004 | `constraint = admin.key() == state.admin`은 `admin` 필드에 붙지만 `state`와의 관계를 검증한다. 어느 쪽 필드에 붙어 있어도 인정한다 |
| **헬퍼 함수 제약** | TF-003 · TF-004 | `constraint = is_stats_for_user(&user, &user_stats)?`의 내용은 읽을 수 없다. 읽지 못한 것을 "미검증"이라 단정하지 않는다 (Critical Rule 3) |
| **반대 방향 PDA 유도** | TF-004 | 형제 계정이 이 계정의 키로 유도되면 관계는 구조적으로 강제된다 |
| **authority 게이트** | TF-003 · TF-004 | 서명자가 프로그램 상태에 묶여 있으면(`has_one = admin` + `admin: Signer`) 외부인은 instruction에 도달하지 못한다. 불일치는 관리자 자신의 실수지 공격이 아니다 |
| **`impl <Accounts>::validate()`** | TF-001 · TF-003 · TF-004 | Anchor의 `#[access_control(ctx.accounts.validate())]`는 검증을 impl 블록에 둔다. `Function.impl_type`으로 연결해 핸들러 본문과 같이 취급한다 |
| **쓰기 대상 전부 주소 고정** | TF-001 | 호출자에게 선택의 여지가 없으면 무서명은 설계(rent 회수, crank)지 인증 누락이 아니다 |
| **`zero`** | TF-003 · TF-004 | `init`과 같다. 새 계정은 아직 무엇과도 관계가 없다 |
| **`signer` 제약 / `Signer` 타입** | TF-002 | 지갑은 System Program 소유다. 주장할 소유 프로그램이 없다 |

### confirmed로 단정하지 않는 조건

| 조건 | 결과 | 이유 |
|---|---|---|
| 핸들러를 못 찾음 | `needs_review` · MEDIUM | 본문을 읽지 못했으면 "본문에 검사가 없다"고 쓸 수 없다 |
| `/// CHECK:` 주석 보유 | `needs_review` · MEDIUM | Anchor가 unchecked 계정에 강제하는 주석. 작성자가 다른 곳에서 검증한다고 명시한 것이다. 검증할 수 없으니 숨기지 않되 단정하지도 않는다 |

### 파서 레벨에서 고친 것

- **`@ CustomError` 구문** — `has_one = multisig @ MultisigError::X`에서 값이 에러까지 포함돼 `has_one` 비교가 전부 실패했다. Anchor에서 아주 흔한 문법이라 영향이 컸다. 값에서 `@` 이후를 잘라낸다 (`raw`에는 남긴다)
- **`Context<S>`로 핸들러 매칭** — `#[program]` 모듈이 매크로로 생성되거나 주석 처리된 레포에서는 `is_instruction`만으로 핸들러를 찾을 수 없다. `Context<S>`를 받는 함수면 `S`의 핸들러로 본다

---

## TF-006 · Unchecked Close Target — Medium

`#[account(mut, close = target)]`은 계정의 lamport를 전부 `target`으로 옮기고 데이터를 0으로 만든다.
**Anchor는 `target`에 대해 아무것도 검증하지 않는다.** `target`이 맨 `UncheckedAccount`/`AccountInfo`면
호출자가 수취인을 정한다.

### 탐지 조건

1. 어떤 `AccountEntry`가 `close = <name>` 제약을 갖는다
2. `<name>`이 같은 구조체에 선언되어 있다 (없으면 판정 불가, 보고하지 않는다)
3. `<name>`의 kind가 `UncheckedAccount` 또는 `AccountInfo`다

### 오탐 방지 조건

| 조건 | 왜 안전한가 |
|---|---|
| **`target`이 `Signer`** | 수취인이 직접 서명했다. 제3자가 가로챌 수 없다 |
| **닫히는 계정이 `has_one = target`** | 수취인이 닫히는 계정의 상태 필드에 고정된다. 가장 강한 결속이다 |
| **`target`이 `is_pinned`** | `seeds` · `address` · `has_one` · `owner` · `zero` · `init` · ATA 유도 중 하나로 주소가 고정됨 |
| **`struct_ties(closed, target)`** | `constraint = buffer.creator == creator.key()`처럼 둘을 직접 비교하는 제약이 구조체 어디에든 있음 |
| **`target`이 타입 계정** | `Account<T>`는 owner 검증을 받는다. 호출자가 고르긴 하지만 임의 주소를 지정할 수는 없다 |

### 측정

| 대상 | 결과 |
|---|---|
| `samples/vault-vulnerable` `CloseVault` | **탐지** (`close = rent_destination`, 맨 UncheckedAccount) |
| `samples/vault-safe` `CloseVault` | **미탐지** (`close = authority` + `has_one = authority`) |
| `squads-protocol/v4` | **1건** — `multisig_remove_spending_limit.rs:24`. `rent_collector`가 `/// CHECK: can be any account.`다. `discover` 노드와 Auditware/radar가 독립적으로 찾아낸 바로 그 지점 |
| `coral-xyz/anchor` | 5건, 전부 `tests/` 내 최소 테스트 프로그램(`close = sol_dest`가 맨 UncheckedAccount). 정탐 |
| `drift-labs/protocol-v2` | **0건**. `ForceDeleteUser`는 `has_one = authority` + `close = authority`라 억제됨 |
| `solana-developers/program-examples` | 0건 |

---

## 삭제된 룰

### TF-007 · Duplicate Mutable Accounts — 구현 후 삭제

작성하고 측정한 뒤 지웠다. **최신 Anchor가 이 검사를 직접 수행한다.**

- `lang/syn/src/codegen/accounts/duplicate_mutable_account_keys.rs`가 검사 코드를 생성하고
  `try_accounts`가 실행한다
- `#[account(mut, dup)]`이 **예외를 선언하는 문법**이다. 즉 기본값이 거부다
- Anchor 자신의 테스트가 같은 계정을 두 번 넘겼을 때 `AnchorError`를 기대한다

따라서 이것을 보고하면 Critical Rule 3(Anchor가 보장하는 것을 취약점으로 판정 금지) 위반이다.

삭제 전 측정: `drift-labs/protocol-v2` 24건, `squads-protocol/v4` 1건, **`samples/vault-safe` 1건**,
진짜 0건. Auditware/radar는 이 템플릿을 아직 배포한다 — `docs/tool-evaluation.md` 참조.
