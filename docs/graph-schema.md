# Graph Schema

## ID 규칙

전 시스템(그래프 · Finding · PDF)의 조인 키. `file`은 항상 레포 상대경로.

```
prog:<program>                      Program
ix:<program>::<name>                Instruction
fn:<file>::<name>                   Function
acct:<file>::<Struct>.<field>       Account (instruction 컨텍스트의 한 필드)
state:<file>::<Struct>              온체인 상태 구조체
pda:<file>::<Struct>.<field>        PDA
auth:<file>::<Struct>.<field>       Authority (Signer 또는 권한 Account)
cpi:<file>::<fn>@<line>             CPI 지점
finding:<RULE_ID>-<nnn>             Finding
```

## NodeType

| 타입 | 생성 근거 |
|---|---|
| `Program` | `#[program]` 모듈 |
| `Instruction` | 프로그램 모듈 직속 함수 |
| `Function` | 그 밖의 함수 (헬퍼) |
| `Account` | `#[derive(Accounts)]` 필드 |
| `PDA` | `seeds` 제약이 있거나 PDA로 판정된 Account |
| `Authority` | `kind == Signer` 또는 권한 이름 패턴 |
| `CPI` | `is_cpi == true` 인 호출 지점 |
| `TokenAccount` | `inner_ty == "TokenAccount"` |
| `Asset` | 자금/토큰을 보유하는 Account (TokenAccount, lamports 이동 대상) |
| `SecurityFinding` | Finding 1:1 |

## EdgeType

| 타입 | 의미 | 근거 |
|---|---|---|
| `CALLS` | 함수 호출 | `Function.calls[]` |
| `USES` | instruction이 Account 사용 | `account_reads[]` |
| `DERIVES` | PDA 유도 | `seeds` 제약 |
| `OWNS` | 소유 관계 | `has_one`, 상태 구조체의 Pubkey 필드 |
| `CONTROLS` | 권한 보유 | Authority → Account |
| `INVOKES` | CPI | CPI 노드 → 대상 Program |
| `READS` / `WRITES` | 읽기 / 쓰기 | `is_mut` 여부 |
| `ASSOCIATED_WITH` | 같은 instruction 컨텍스트 | Accounts 구조체 소속 |
| `VULNERABLE_TO` | Finding 연결 | Node ↔ SecurityFinding |

## 렌더링 규칙 (frontend/components/graph)

| 속성 | 값 | 시각 표현 |
|---|---|---|
| `origin` | `static` | 실선 엣지, 채워진 노드 |
| | `ai` | **점선 엣지, 외곽선만** — AI 추론임이 한눈에 보여야 함 |
| `risk` | `critical` / `high` | 노드 외곽 적색 글로우 |
| | `medium` / `low` | 황색 / 회색 테두리 |
| | `null` | 기본 |
| `finding_ids` | 비어있지 않음 | 노드에 배지 표시, 클릭 시 Finding 패널 스크롤 |

공격 경로(`ThreatModel.attack_paths`)는 경로상의 엣지를 애니메이션 강조한다. 경로의 모든
node_id는 정적 분석 결과에 존재해야 하며, 아니면 `ai/validate.py`가 그 경로를 버린다.

## 노이즈 필터

`graph.py`는 `calls[]`에서 다음을 `CALLS` 엣지로 만들지 않는다 (분석기 JSON에는 근거로 남아있다):
`Ok`, `Err`, `Some`, `None`, `clone`, `to_account_info`, `key`, `unwrap`, `ok_or`, `into`,
`as_ref`, `checked_add`, `checked_sub`, `checked_mul`, `iter`, `collect`, `len`, `push`, `format`.
