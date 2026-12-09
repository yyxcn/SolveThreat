# 기존 Solana 정적 분석 도구 평가

측정일: 2026-12-09. 목적은 하나다 — **직접 만든 룰 5종 대신 기존 도구를 쓰는 것이 나은가.**

## 후보와 1차 탈락

| 도구 | 판정 | 이유 |
|---|---|---|
| [sec3 X-Ray](https://sec3.dev/) | 탈락 | 50종 이상으로 가장 넓지만 계정·클라우드 기반. 임의 URL을 받는 파이프라인에 넣을 수 없다 |
| [Ackee / Trident](https://github.com/Ackee-Blockchain/trident) (410★) | 탈락 | 퍼징. 대상 프로그램을 **빌드·실행**해야 한다 — Critical Rule 1 정면 위반 |
| [crytic/solana-lints](https://github.com/crytic/solana-lints) | 탈락 | 아카이브됨. clippy 드라이버라 컴파일 필요 |
| [Auditware/radar](https://github.com/Auditware/radar) (153★) | **실측 대상** | 유지보수 중, Anchor 템플릿 36종, `syn` AST 기반 — 우리와 같은 아키텍처, 대상 코드를 실행하지 않음 |

Semgrep은 애초에 제외했다. Anchor는 매크로 기반이고 `#[account(has_one = authority, seeds = [...], bump)]`는
텍스트 패턴으로 읽으면 의미를 잃는다.

## radar 실측

radar의 공식 실행 경로는 Django + Postgres + RabbitMQ + Celery + controller 5컨테이너다.
측정을 위해 엔진만 떼어 돌렸다 — `api/utils/`(Rust 관련 2,425줄)는 stdlib + `toml` + `rust_syn`만
임포트하므로 분리가 가능하고, `rust_syn`(pyo3 확장)은 `syn::parse_file` → `syn_serde::json` 한 줄이라
동등한 Rust 바이너리로 대체했다.

템플릿 36종(`accent: anchor|rust`, `language: rust`) 전체를 돌린 결과:

| 대상 | 우리 룰 5종 | radar 36종 | Haiku discover 노드 |
|---|---|---|---|
| `samples/vault-vulnerable` (의도적 취약) | **9** | 6 | +3 (룰 밖 클래스) |
| `samples/vault-safe` (대조군, 정답 0) | **0** | **1** | — |
| `squads-protocol/v4` @ `3a39735` (감사 완료) | **0** | **15** | **1** |

squads 전체 레포로 돌리면 24건이 되는데, 그중 11건이 `cli/`(온체인 프로그램이 아닌 클라이언트)다.
위 표는 `programs/`로 범위를 맞춘 공정한 비교다.

### 표본 검증 — squads 15건 중 5건

| 위치 | 템플릿 | 판정 |
|---|---|---|
| `multisig_remove_spending_limit.rs:23` | Unchecked Close Target | **진짜.** `close = rent_collector`이고 `rent_collector`는 `/// CHECK: can be any account.` |
| `transaction_buffer_close.rs:17` | Unchecked Close Target | **오탐.** 바로 옆 줄에 `constraint = transaction_buffer.creator == creator.key()` |
| `transaction_accounts_close.rs:286` | Missing Bump Seed Canonicalization | **오탐.** `Pubkey::create_program_address`를 저장된 bump와 함께 쓰는 정석 패턴 |
| `ephemeral_signers.rs:24` | Missing Bump Seed Canonicalization | **오탐.** 같은 사유 |
| `cli/**` × 11 | Type Cosplay | **범위 오류.** 온체인 프로그램이 아님 |

radar 자신도 이 템플릿 다수에 `certainty: Low`를 매겨 놓았다. 힌트이지 Finding이 아니라는
뜻이고, 그 전제는 사람이 전수 검토한다는 것이다.

## 결론

**룰 개수는 측정 지표가 아니다.**

radar는 룰이 7배 많은데 취약 샘플에서 더 적게 잡았고(6 vs 9), 감사받은 프로덕션 코드에서
15배 시끄러웠다. 놓친 억제 조건이 정확히 우리가 커밋 `250c0a3`(감사받은 레포 4개, 613건 → 214건)에서
깎아낸 것들이다 — 저장된 bump, 바로 옆의 constraint, Anchor 타입이 이미 보장하는 것.

그래서 36종을 그대로 도입하면 그 작업을 되돌리게 된다. 도입하지 않는다.

커버리지 공백은 다른 방식으로 메운다. `discover` 노드가 소스를 직접 읽고
`Observation`을 낸다 — Finding 개수에 합산하지 않고, 인용문을 소스와 대조해 검증하며,
severity 상한은 `medium`이다. squads에서 radar가 15건 중에 묻어버린 유일한 진짜 문제
(`/// CHECK: can be any account.`)를 이 노드는 **1건만 내면서** 찾았다.

### 남은 선택지

- **선별 도입** — 감사받은 레포 4개에서 0건이고 취약 샘플에서 탐지되는 템플릿만 채택.
  현재 데이터로는 통과할 템플릿이 거의 없고, 재튜닝 비용은 직접 쓰는 것과 같다.
- **힌트 공급기로 활용** — radar 출력을 Finding으로 내보내지 않고 `discover` 노드에
  "시끄러운 스캐너가 여기를 지목했다, 소스로 검증하라"고 넘긴다. recall은 radar,
  precision은 모델. 다만 GPL-3.0 전환과 분석 시간 +22초를 감수해야 한다.

## 평가가 만든 결과물

측정은 두 가지를 바꿨다.

**TF-006 `Unchecked Close Target` 추가.** radar와 `discover` 노드가 squads에서 독립적으로
찾아낸 유일한 진짜 문제가 close 대상 미검증이었다. 룰로 만들면서 radar가 오탐을 낸
`transaction_buffer_close.rs`는 기존 헬퍼 `struct_ties()`로, drift의 `ForceDeleteUser`는
새로 넣은 `has_one = <target>` 억제로 걸러진다. 결과: 감사받은 레포 4개에서 6건
(squads 1 + anchor의 테스트 픽스처 5), 전부 사람 검증 통과. `vault-safe` 0건.

**TF-007 `Duplicate Mutable Accounts`는 작성 후 삭제.** 최신 Anchor가 이 검사를 직접 한다
(`duplicate_mutable_account_keys.rs` 코드 생성, `#[account(mut, dup)]`이 예외 선언 문법).
삭제 전 측정은 drift 24건 · squads 1건 · **vault-safe 1건** · 진짜 0건이었다.
radar는 이 템플릿을 아직 배포하고 있다.

두 번째가 더 중요한 교훈이다. 룰을 늘리는 작업의 대부분은 탐지 로직이 아니라
**프레임워크가 이미 하는 일을 확인하는 것**이고, 그걸 건너뛴 룰셋이 radar의 15건이다.

## 재현

측정 코드는 저장소에 넣지 않았다. radar가 GPL-3.0이고 이 저장소는 MIT라, 벤더링하지 않기로
한 이상 코드를 들여올 이유가 없다. 재현 절차는 다음과 같다.

1. `git clone --depth 1 https://github.com/Auditware/radar`
2. `radar/api/utils/`를 작업 디렉터리로 복사
3. `parse_rust_to_ast(src: str) -> str`를 제공하는 `rust_syn` 모듈을 둔다
   (`syn::parse_file` → `syn_serde::json::to_string`)
4. 템플릿별로
   `inject_code_lines(tpl["rule"], [f"ast = parse_ast({repr(ast_dict)}, 'rust').items()"])`
   → `wrapped_exec` → `process_template_outputs`

4번에서 `repr`이어야 한다. `json.dumps`는 `true`/`false`/`null`을 내고 이건 Python 리터럴이 아니다.
