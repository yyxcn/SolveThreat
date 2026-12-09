# Architecture

## 데이터 흐름

```mermaid
flowchart TD
    U[사용자: GitHub URL] --> R[backend/app/repo.py<br/>clone · 크기제한 · 민감파일 제외]
    R --> A["analyzer (Rust)<br/>syn AST · Anchor 제약 · 콜그래프"]
    A -->|stdout JSON| P[backend/app/analyzer.py<br/>파싱 + Pydantic 검증]
    P --> RU[rules<br/>보안 룰 5종]
    RU --> F["Finding[]<br/>origin=static"]
    P --> G[graph.py<br/>Node/Edge 생성]
    G --> GS["SecurityGraph<br/>origin=static"]
    F --> AI
    GS --> AI[ai/ Provider<br/>Mock | Claude<br/>LangGraph: assess → exploit]
    AI --> V[ai/validate.py<br/>없는 ID·파일·라인 거부]
    V --> TM["ThreatModel<br/>origin=ai"]
    F --> AR[AnalysisResult]
    GS --> AR
    TM --> AR
    AR --> API["FastAPI<br/>GET /api/analysis/{id}"]
    AR --> RP[report/<br/>Jinja2 → PDF]
    API --> FE[frontend<br/>React Flow + Finding 패널]

    style A fill:#2d1b1b,stroke:#c44
    style V fill:#1b2d1b,stroke:#4c4
    style AR fill:#1b1b2d,stroke:#44c
```

## 신뢰 경계

| 경계 | 통과하는 것 | 통과 못 하는 것 |
|---|---|---|
| clone → analyzer | `.rs` 소스 텍스트 | `.env`, 키 파일, 빌드 스크립트 실행 |
| analyzer → backend | stdout JSON 1회 | Rust 코드 재파싱, 절대경로 |
| backend → AI | 코드 발췌 + 구조 요약 | 민감 파일 내용, 레포 전체 |
| AI → AnalysisResult | 기존 노드 ID를 참조하는 위협·공격경로 | 새로 발명한 함수/Account/파일 |

분석 대상 코드는 어느 경계에서도 **실행되지 않는다**.

## 모듈 책임

| 모듈 | 답하는 질문 | 모르는 것 |
|---|---|---|
| `repo.py` | 무엇을 분석할 것인가 | 코드 내용 |
| `analyzer/` | 코드에 무엇이 있는가 | 네트워크, 위험도 |
| `rules.rs` | 무엇이 검증되지 않았는가 | 시각화, AI |
| `graph.py` | 관계를 어떻게 보여줄 것인가 | 위협 시나리오 |
| `ai/` | 그 관계가 왜 위험한가 | 코드 파싱 |
| `report/` | 확정된 결과를 어떻게 문서화하는가 | 분석 로직 |

하위 모듈은 상위 모듈을 import하지 않는다.

## AI 레이어 (Phase 5)

```
ai/base.py       Provider 인터페이스. TF_AI_PROVIDER + ANTHROPIC_API_KEY로 결정
ai/mock.py       키 없이 전 파이프라인 검증. 출력에 [MOCK] 강제
ai/claude.py     anthropic SDK 호출 1개(구조화 출력 · refusal fallback · 토큰 계측)
ai/workflow.py   LangGraph 2노드 + 컨텍스트 패킹 + JSON 스키마
ai/validate.py   정적 분석에 없는 node_id/finding_id 전부 거부 → dropped[]
```

LangGraph는 **오케스트레이션만** 한다. 모델 호출은 공식 `anthropic` SDK로 직접 하는데,
구조화 출력(`output_config.format`)·refusal fallback·토큰 계측을 래퍼 뒤에 숨기면
"AI가 ID를 발명하지 못한다"는 보장을 코드로 확인할 수 없기 때문이다.

**노드가 2개인 이유는 측정 결과다.** 출력 JSON 스키마가 프롬프트 캐시 프리픽스에 포함되므로,
스키마가 서로 다른 호출은 같은 시스템 프롬프트를 공유해도 캐시를 읽지 못하고 쓰기 비용(1.25배)
만 낸다. 4노드+캐싱이 2노드+캐싱없음보다 2배 비싸고 느렸다. 자세한 수치는 `roadmap.md`.

세 가지 안전장치가 코드에 있다.

| 장치 | 위치 | 막는 것 |
|---|---|---|
| ID 검증 | `ai/validate.py` | AI가 없는 노드·Finding을 참조하는 것. 버린 이유를 `dropped[]`에 남긴다 |
| 실패 격리 | `main.py` | AI 실패가 근거 있는 Finding까지 "error"로 날리는 것 |
| 일일 예산 | `store.claim_ai_slot` | 공개된 API의 키를 아무나 소진하는 것. 원자적이라 동시 요청이 마지막 슬롯을 같이 못 가져간다 |

AI에게 보내는 것은 **분석 결과뿐**이다. 레포 경로는 전부 레포 상대경로이고(절대경로 유출 방지),
민감 파일은 `repo.py`가 clone 직후 삭제하므로 분석기가 애초에 읽지 않는다.
