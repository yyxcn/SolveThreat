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
    GS --> AI[ai/ Provider<br/>Mock | Claude]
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
