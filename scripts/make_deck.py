#!/usr/bin/env python3
"""SolveThreat 해커톤 발표자료 생성.

    pip install python-pptx && python3 scripts/make_deck.py

슬라이드에 적힌 수치는 전부 실제 실행 결과다. 출처는 각 슬라이드 하단 캡션에 있고,
원본은 work/solvethreat.db의 분석 레코드와 커밋 250c0a3이다.
"""

from __future__ import annotations

from pathlib import Path

from pptx import Presentation
from pptx.dml.color import RGBColor
from pptx.enum.shapes import MSO_SHAPE
from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
from pptx.util import Inches, Pt

# ── Theme ──────────────────────────────────────────────────────────────────
BG = RGBColor(0x0A, 0x0A, 0x0F)
CARD = RGBColor(0x16, 0x1B, 0x22)
CARD2 = RGBColor(0x1E, 0x25, 0x2E)
ACCENT = RGBColor(0x22, 0xD3, 0xEE)  # cyan — 제품 UI와 동일
ACCENT2 = RGBColor(0x83, 0x6E, 0xF9)
DANGER = RGBColor(0xF4, 0x3F, 0x5E)
OK = RGBColor(0x10, 0xB9, 0x81)
WARN = RGBColor(0xF5, 0x9E, 0x0B)
TEXT = RGBColor(0xE6, 0xE8, 0xEB)
MUTED = RGBColor(0x8B, 0x94, 0xA3)
DIM = RGBColor(0x5A, 0x63, 0x72)

FONT = "Pretendard"
MONO = "SF Mono"

W, H = Inches(13.333), Inches(7.5)
M = Inches(0.95)  # 좌우 여백
CW = W - 2 * M  # 본문 폭


# ── Helpers ────────────────────────────────────────────────────────────────
def slide(prs, bg=BG):
    s = prs.slides.add_slide(prs.slide_layouts[6])
    f = s.background.fill
    f.solid()
    f.fore_color.rgb = bg
    return s


def text(
    s,
    left,
    top,
    width,
    height,
    body,
    size=18,
    color=TEXT,
    bold=False,
    align=PP_ALIGN.LEFT,
    font=FONT,
    space=4,
    line=None,
):
    """body: str 또는 (문자열, 덮어쓸 옵션 dict) 리스트."""
    box = s.shapes.add_textbox(left, top, width, height)
    tf = box.text_frame
    tf.word_wrap = True
    tf.margin_left = tf.margin_right = tf.margin_top = tf.margin_bottom = 0
    items = body if isinstance(body, list) else [body]
    for i, item in enumerate(items):
        txt, opt = item if isinstance(item, tuple) else (item, {})
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = txt
        p.alignment = opt.get("align", align)
        p.space_after = Pt(opt.get("space", space))
        if line or opt.get("line"):
            p.line_spacing = opt.get("line", line)
        for r in p.runs or [p.add_run()]:
            r.font.size = Pt(opt.get("size", size))
            r.font.color.rgb = opt.get("color", color)
            r.font.bold = opt.get("bold", bold)
            r.font.name = opt.get("font", font)
    return box


def rect(s, left, top, width, height, fill=CARD, line_color=None, radius=0.06):
    shp = s.shapes.add_shape(MSO_SHAPE.ROUNDED_RECTANGLE, left, top, width, height)
    shp.adjustments[0] = radius
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    if line_color:
        shp.line.color.rgb = line_color
        shp.line.width = Pt(1.25)
    else:
        shp.line.fill.background()
    shp.shadow.inherit = False
    shp.text_frame.text = ""
    return shp


def bar(s, left, top, width, height, fill):
    shp = s.shapes.add_shape(MSO_SHAPE.RECTANGLE, left, top, width, height)
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    shp.line.fill.background()
    shp.shadow.inherit = False
    return shp


def arrow(s, left, top, width, height=Inches(0.26), fill=DIM):
    shp = s.shapes.add_shape(MSO_SHAPE.RIGHT_ARROW, left, top, width, height)
    shp.fill.solid()
    shp.fill.fore_color.rgb = fill
    shp.line.fill.background()
    shp.shadow.inherit = False
    return shp


def header(s, num, title, sub=None):
    bar(s, M, Inches(0.72), Inches(0.055), Inches(0.42), ACCENT)
    text(s, M + Inches(0.22), Inches(0.68), CW, Inches(0.5), title, size=27, bold=True)
    text(
        s,
        W - M - Inches(1.2),
        Inches(0.76),
        Inches(1.2),
        Inches(0.3),
        f"{num:02d}",
        size=12,
        color=DIM,
        bold=True,
        align=PP_ALIGN.RIGHT,
        font=MONO,
    )
    if sub:
        text(s, M + Inches(0.22), Inches(1.21), CW, Inches(0.35), sub, size=13, color=MUTED)


def footnote(s, body):
    # 두 줄까지 들어간다. 게이트 설명처럼 한 줄로 줄이면 뜻이 깎이는 각주가 있다.
    text(
        s,
        M,
        H - Inches(1.0),
        CW,
        Inches(0.62),
        body,
        size=10,
        color=DIM,
        line=1.35,
    )


def centered(shape, body, size, color, bold=False, font=FONT):
    tf = shape.text_frame
    tf.word_wrap = True
    tf.vertical_anchor = MSO_ANCHOR.MIDDLE
    tf.margin_left = tf.margin_right = Inches(0.12)
    items = body if isinstance(body, list) else [body]
    for i, item in enumerate(items):
        txt, opt = item if isinstance(item, tuple) else (item, {})
        p = tf.paragraphs[0] if i == 0 else tf.add_paragraph()
        p.text = txt
        p.alignment = PP_ALIGN.CENTER
        p.space_after = Pt(opt.get("space", 2))
        for r in p.runs or [p.add_run()]:
            r.font.size = Pt(opt.get("size", size))
            r.font.color.rgb = opt.get("color", color)
            r.font.bold = opt.get("bold", bold)
            r.font.name = opt.get("font", font)


# ── Slides ─────────────────────────────────────────────────────────────────
def s01_title(prs):
    s = slide(prs)
    bar(s, Inches(0), Inches(0), W, Inches(0.09), ACCENT)
    text(
        s,
        M,
        Inches(2.15),
        CW,
        Inches(0.4),
        "SOLANA / ANCHOR SECURITY",
        size=13,
        color=ACCENT,
        bold=True,
    )
    text(s, M, Inches(2.62), CW, Inches(1.2), "SolveThreat", size=62, bold=True)
    text(
        s,
        M,
        Inches(3.85),
        CW,
        Inches(0.9),
        "GitHub 주소 하나로 끝내는 Solana 스마트컨트랙트 보안 감사",
        size=22,
        color=TEXT,
    )
    text(
        s,
        M,
        Inches(4.42),
        CW,
        Inches(0.5),
        "정적 분석 → 지식 그래프 → AI 위협 모델링 → 감사 보고서 PDF",
        size=15,
        color=MUTED,
    )
    bar(s, M, Inches(5.35), Inches(1.6), Inches(0.035), ACCENT)
    text(
        s,
        M,
        Inches(5.62),
        CW,
        Inches(0.6),
        "Busan Solana Hackathon 2026 · github.com/yyxcn/SolveThreat",
        size=12,
        color=DIM,
        font=MONO,
    )
    return s


def s02_problem(prs):
    s = slide(prs)
    header(
        s,
        2,
        "Solana 취약점의 대부분은 '안 한 일'에서 나온다",
        "프로그램은 상태를 갖지 않는다. 모든 계정이 외부에서 주입되고, 검증은 전적으로 프로그램 책임이다.",
    )
    y = Inches(2.0)
    cards = [
        ("계정은 공격자가 고른다", "트랜잭션에 어떤 계정을 넣을지는 호출자가 정한다.\n프로그램이 확인하지 않으면 그대로 통과한다."),
        ("검증 누락은 눈에 안 보인다", "버그는 '있는 코드'가 아니라 '없는 제약'이다.\n코드 리뷰로 가장 놓치기 쉬운 형태."),
        ("감사는 비싸고 느리다", "외부 감사는 수천만 원, 수 주 단위.\n배포 전 자가 점검 수단이 사실상 없다."),
    ]
    cw = (CW - Inches(0.5)) / 3
    for i, (t, d) in enumerate(cards):
        x = M + i * (cw + Inches(0.25))
        rect(s, x, y, cw, Inches(2.0), CARD)
        bar(s, x, y, cw, Inches(0.045), DANGER)
        text(s, x + Inches(0.3), y + Inches(0.45), cw - Inches(0.6), Inches(0.5), t, size=16, bold=True)
        text(
            s,
            x + Inches(0.3),
            y + Inches(1.0),
            cw - Inches(0.6),
            Inches(0.9),
            d,
            size=12,
            color=MUTED,
            line=1.45,
        )

    rect(s, M, Inches(4.45), CW, Inches(1.35), CARD2, ACCENT)
    text(
        s,
        M + Inches(0.42),
        Inches(4.72),
        CW - Inches(0.84),
        Inches(0.9),
        [
            ("그래서 질문은 이것이다", {"size": 12, "color": ACCENT, "bold": True}),
            ('"이 프로그램은 무엇을 하는가"가 아니라 "무엇을 검증하지 않는가"', {"size": 21, "bold": True}),
        ],
    )
    footnote(s, "Solana 주요 사고 유형: signer 누락 · owner 미확인 · PDA 미검증 · 계정 관계 미검증 · 임의 CPI · close 대상 미검증")
    return s


def s03_gap(prs):
    s = slide(prs)
    header(
        s,
        3,
        "패턴 매칭 스캐너는 오탐으로 죽는다",
        "Anchor는 타입과 제약으로 이미 많은 것을 보장한다. 그걸 모르면 전부 취약점으로 보인다.",
    )
    y = Inches(2.05)
    rect(s, M, y, CW / 2 - Inches(0.18), Inches(2.9), CARD, DANGER)
    text(
        s,
        M + Inches(0.35),
        y + Inches(0.3),
        CW / 2 - Inches(0.9),
        Inches(0.4),
        "단순 패턴 매칭",
        size=15,
        bold=True,
        color=DANGER,
    )
    text(
        s,
        M + Inches(0.35),
        y + Inches(0.85),
        CW / 2 - Inches(0.9),
        Inches(1.8),
        [
            ('"grep Signer< 없으면 취약"', {"size": 13, "font": MONO, "color": TEXT}),
            ("· #[account(has_one = ...)] 제약을 못 본다", {"size": 13, "color": MUTED}),
            ("· 본문의 require_keys_eq! 수동 검증을 못 본다", {"size": 13, "color": MUTED}),
            ("· Account<'info, T>의 자동 owner 검증을 못 본다", {"size": 13, "color": MUTED}),
            ("→ 수백 건의 Finding, 전부 사람이 다시 읽어야 함", {"size": 13, "color": DANGER, "bold": True}),
        ],
        space=7,
    )

    rx = M + CW / 2 + Inches(0.18)
    rect(s, rx, y, CW / 2 - Inches(0.18), Inches(2.9), CARD, OK)
    text(
        s,
        rx + Inches(0.35),
        y + Inches(0.3),
        CW / 2 - Inches(0.9),
        Inches(0.4),
        "SolveThreat: AST 기반 판정",
        size=15,
        bold=True,
        color=OK,
    )
    text(
        s,
        rx + Inches(0.35),
        y + Inches(0.85),
        CW / 2 - Inches(0.9),
        Inches(1.8),
        [
            ("syn으로 Rust를 파싱해 셋을 모두 확인한 뒤 판정", {"size": 13, "color": TEXT}),
            ("· Anchor 타입 (Signer, Account<T>, Program<T>)", {"size": 13, "color": MUTED}),
            ("· #[account(...)] 제약 (has_one, seeds, constraint)", {"size": 13, "color": MUTED}),
            ("· 함수 본문의 수동 검증 (require!, require_keys_eq!)", {"size": 13, "color": MUTED}),
            ("→ 근거(file:line + 코드 인용) 없는 Finding은 만들지 않음", {"size": 13, "color": OK, "bold": True}),
        ],
        space=7,
    )
    footnote(s, "Critical Rule 2·3 — 모든 Finding은 file + line + code_evidence를 갖는다. 셋 중 하나라도 비면 Finding이 아니다.")
    return s


def s04_pipeline(prs):
    s = slide(prs)
    header(s, 4, "파이프라인", "데이터는 한 방향으로만 흐른다. 각 단계는 앞 단계의 출력만 읽는다.")

    steps = [
        ("GitHub URL", "주소 입력", ACCENT),
        ("Clone", "크기·경로 제한\n민감파일 삭제", ACCENT),
        ("Rust AST", "syn 2 Visitor\n#[program] 추출", ACCENT2),
        ("보안 룰", "TF-001~006\n억제 조건과 쌍", ACCENT2),
        ("Graph", "노드·엣지\norigin=static", OK),
        ("AI 레이어", "LangGraph 3노드\n해석 + 탐지", WARN),
        ("PDF 보고서", "12개 섹션\nWeasyPrint", OK),
    ]
    n = len(steps)
    gap = Inches(0.17)
    cw = (CW - gap * (n - 1)) / n
    y = Inches(2.3)
    for i, (t, d, col) in enumerate(steps):
        x = M + i * (cw + gap)
        rect(s, x, y, cw, Inches(1.65), CARD)
        bar(s, x, y, cw, Inches(0.045), col)
        text(s, x + Inches(0.1), y + Inches(0.32), cw - Inches(0.2), Inches(0.4), t,
             size=12, bold=True, align=PP_ALIGN.CENTER)
        text(s, x + Inches(0.08), y + Inches(0.78), cw - Inches(0.16), Inches(0.75), d,
             size=9, color=MUTED, align=PP_ALIGN.CENTER, line=1.3)
        if i < n - 1:
            arrow(s, x + cw + Inches(0.01), y + Inches(0.72), gap - Inches(0.02), Inches(0.2))

    rect(s, M, Inches(4.45), CW, Inches(1.5), CARD2)
    text(
        s,
        M + Inches(0.42),
        Inches(4.7),
        CW - Inches(0.84),
        Inches(1.1),
        [
            ("신뢰 경계는 JSON 한 번", {"size": 13, "color": ACCENT, "bold": True}),
            ("Rust 분석기는 네트워크를 모르고, Python 백엔드는 Rust 코드를 재파싱하지 않는다.", {"size": 14}),
            ("분석 대상 코드는 어느 단계에서도 실행·빌드되지 않는다. 읽기만 한다.", {"size": 14, "color": OK, "bold": True}),
        ],
        space=5,
    )
    footnote(s, "민감파일 제외: .env* · *.pem · *id.json · *keypair* · secrets* — 삭제 후 분석하므로 내용이 AI로 전송될 경로 자체가 없다.")
    return s


def s05_rules(prs):
    s = slide(prs)
    header(s, 5, "보안 룰 — 각 룰은 '억제 조건'과 한 쌍이다", "탐지 조건만 있는 룰은 오탐 생성기다. 무엇을 보면 탐지를 취소할지가 룰의 절반이다.")

    rows = [
        ("TF-001", "Missing Signer", "권한 계정이 서명하지 않음", "Signer<'info> / constraint에 is_signer"),
        ("TF-002", "Missing Owner", "소유 프로그램 미확인", "Account<'info, T> / 명시적 owner 제약"),
        ("TF-003", "PDA Validation", "seeds 없음, 또는 seeds만 있고 bump 없음", "seeds + bump 동시 존재"),
        ("TF-004", "Account Relationship", "계정 간 관계 미검증", "has_one / require_keys_eq! 본문 검증"),
        ("TF-005", "Arbitrary CPI", "CPI 대상 program_id 미검증", "Program<'info, T> / 주소 비교"),
        ("TF-006", "Unchecked Close Target", "close 대상을 호출자가 지정", "Signer / has_one = target / 주소 고정"),
    ]
    y = Inches(2.0)
    hdr = ["룰", "이름", "탐지", "억제(오탐 방지) 조건"]
    cols = [Inches(1.0), Inches(2.5), Inches(3.3), Inches(4.65)]
    x = M
    for i, (h, w) in enumerate(zip(hdr, cols)):
        text(s, x + Inches(0.14), y, w, Inches(0.3), h, size=11, bold=True,
             color=ACCENT if i == 3 else MUTED)
        x += w
    y += Inches(0.42)
    for rid, name, det, sup in rows:
        rect(s, M, y, CW, Inches(0.58), CARD)
        x = M
        vals = [
            (rid, {"size": 12, "bold": True, "font": MONO, "color": ACCENT}),
            (name, {"size": 12, "bold": True}),
            (det, {"size": 11, "color": MUTED}),
            (sup, {"size": 11, "color": OK, "font": MONO}),
        ]
        for (v, opt), w in zip(vals, cols):
            text(s, x + Inches(0.14), y + Inches(0.16), w - Inches(0.2), Inches(0.4), v, **{
                "size": opt.get("size", 12),
                "color": opt.get("color", TEXT),
                "bold": opt.get("bold", False),
                "font": opt.get("font", FONT),
            })
            x += w
        y += Inches(0.66)
    footnote(s, "머지 게이트 — 감사받은 레포 4개에서 나온 건이 전부 사람 검증을 통과하고, vault-vulnerable 탐지·vault-safe 미탐지여야 한다.\nTF-007(duplicate mutable)은 이 게이트에서 탈락해 삭제했다. 최신 Anchor가 그 검사를 직접 수행한다.")
    return s


def s06_fp(prs):
    s = slide(prs)
    header(s, 6, "오탐과의 싸움 — 이 프로젝트가 실제로 한 일", "감사를 이미 통과한 실제 레포 4개에 돌려서, 나온 Finding을 한 건씩 '왜 틀렸는지' 추적했다.")

    y = Inches(2.1)
    bw = Inches(3.1)
    rect(s, M, y, bw, Inches(1.9), CARD, DANGER)
    centered(s.shapes[-1], [
        ("613", {"size": 50, "bold": True, "color": DANGER, "font": MONO}),
        ("수정 전 Finding", {"size": 12, "color": MUTED}),
    ], 50, DANGER)

    arrow(s, M + bw + Inches(0.35), y + Inches(0.78), Inches(0.75), Inches(0.34), DIM)

    rect(s, M + bw + Inches(1.45), y, bw, Inches(1.9), CARD, OK)
    centered(s.shapes[-1], [
        ("214", {"size": 50, "bold": True, "color": OK, "font": MONO}),
        ("오탐 원인 9개 수정 후", {"size": 12, "color": MUTED}),
    ], 50, OK)

    rx = M + 2 * bw + Inches(1.8)
    rect(s, rx, y, CW - 2 * bw - Inches(1.8), Inches(1.9), CARD2)
    text(s, rx + Inches(0.3), y + Inches(0.3), CW - 2 * bw - Inches(2.4), Inches(1.4),
         [
             ("검증 대상 (감사 완료된 실제 레포)", {"size": 11, "color": ACCENT, "bold": True}),
             ("coral-xyz/anchor @ c0feeee", {"size": 11, "font": MONO, "color": MUTED}),
             ("drift-labs/protocol-v2 @ 13e8e9b", {"size": 11, "font": MONO, "color": MUTED}),
             ("squads-protocol/v4 @ 3a39735", {"size": 11, "font": MONO, "color": MUTED}),
             ("solana-developers/program-examples @ afbb92d", {"size": 11, "font": MONO, "color": MUTED}),
         ], space=4)

    y2 = Inches(4.35)
    text(s, M, y2, CW, Inches(0.3), "고친 오탐 원인 (일부)", size=12, bold=True, color=ACCENT)
    causes = [
        "Anchor가 보장하는 Account<'info, T>의 owner 검증을 룰이 모르고 있었음",
        "함수 본문의 require_keys_eq! 수동 검증을 보지 않고 제약만 확인했음",
        "Program<'info, System> 같은 표준 프로그램 계정을 CPI 위험으로 분류했음",
    ]
    yy = y2 + Inches(0.38)
    for c in causes:
        bar(s, M, yy + Inches(0.07), Inches(0.035), Inches(0.2), ACCENT)
        text(s, M + Inches(0.2), yy, CW - Inches(0.3), Inches(0.3), c, size=13, color=TEXT)
        yy += Inches(0.42)
    footnote(s, "커밋 250c0a3 — '오탐 원인 9개 수정: 감사받은 레포 4개에서 613건 → 214건'. 남은 214건은 전수 검토가 아니라 룰당 3건 표본 검토까지 수행했다.")
    return s


def s07_graph(prs):
    s = slide(prs)
    header(s, 7, "Knowledge Graph — 정적 사실과 AI 추론을 섞지 않는다", "모든 노드·엣지·Finding은 origin 축을 갖는다. UI는 static을 실선, ai를 점선으로 그린다.")

    y = Inches(2.05)
    half = CW / 2 - Inches(0.18)
    rect(s, M, y, half, Inches(2.5), CARD, ACCENT)
    text(s, M + Inches(0.35), y + Inches(0.28), half - Inches(0.7), Inches(0.4),
         "origin — 누가 말했나", size=15, bold=True, color=ACCENT)
    text(s, M + Inches(0.35), y + Inches(0.85), half - Inches(0.7), Inches(1.4),
         [
             ("static — 코드에 근거가 있다 (실선)", {"size": 14, "color": TEXT}),
             ("ai — 모델의 해석이다 (점선)", {"size": 14, "color": TEXT}),
             ("AI는 노드를 새로 만들 수 없다. 이미 존재하는 노드에 해석만 덧붙인다.",
              {"size": 12, "color": MUTED, "line": 1.4}),
         ], space=9)

    rx = M + CW / 2 + Inches(0.18)
    rect(s, rx, y, half, Inches(2.5), CARD, ACCENT2)
    text(s, rx + Inches(0.35), y + Inches(0.28), half - Inches(0.7), Inches(0.4),
         "confidence — 얼마나 확실한가", size=15, bold=True, color=ACCENT2)
    text(s, rx + Inches(0.35), y + Inches(0.85), half - Inches(0.7), Inches(1.4),
         [
             ("confirmed — 코드 인용으로 직접 확인", {"size": 14, "color": TEXT}),
             ("likely / needs_review — 설계 의도 확인 필요", {"size": 14, "color": TEXT}),
             ("보고서도 7.1(확정) / 7.2(검토 필요)로 나눠 싣는다.",
              {"size": 12, "color": MUTED, "line": 1.4}),
         ], space=9)

    rect(s, M, Inches(4.9), CW, Inches(1.12), CARD2)
    text(s, M + Inches(0.42), Inches(5.08), CW - Inches(0.84), Inches(0.8),
         [
             ("ID 규칙이 전 시스템의 조인 키 — 그래프 · Finding · PDF가 같은 ID로 연결된다",
              {"size": 13, "bold": True, "color": ACCENT}),
             ("fn:<file>::<fn>   ix:<program>::<name>   acct:<file>::<Struct>.<f>   pda:…   finding:<RULE>-<nnn>",
              {"size": 12, "font": MONO, "color": MUTED}),
         ], space=6)
    footnote(s, "실측 규모: program-examples 1,414파일 → 노드 1,511개 / 엣지 1,817개.")
    return s


def s08_ai(prs):
    s = slide(prs)
    header(s, 8, "AI 레이어는 두 가지 일을 한다 — 해석, 그리고 탐지",
           "LangGraph 3노드. assess와 discover는 입력이 겹치지 않아 병렬로 돈다.")

    y = Inches(1.95)
    nodes = [
        ("assess", "Opus 5.5", "정적 Finding을 읽고\n아키텍처 + STRIDE 위협", ACCENT),
        ("discover", "Haiku 5.5", "프로그램 소스를 직접 읽고\n정적 룰 밖을 찾는다", OK),
    ]
    nw = Inches(3.3)
    for i, (t, m, d, col) in enumerate(nodes):
        x = M + i * (nw + Inches(0.35))
        rect(s, x, y, nw, Inches(1.55), CARD)
        bar(s, x, y, nw, Inches(0.045), col)
        text(s, x + Inches(0.26), y + Inches(0.28), nw - Inches(0.52), Inches(0.3), t,
             size=15, bold=True, font=MONO, color=col)
        text(s, x + Inches(0.26), y + Inches(0.62), nw - Inches(0.52), Inches(0.25), m,
             size=10, color=MUTED, font=MONO)
        text(s, x + Inches(0.26), y + Inches(0.92), nw - Inches(0.52), Inches(0.6), d,
             size=11, color=TEXT, line=1.35)
    text(s, M + Inches(1.9), y + Inches(1.66), Inches(4.2), Inches(0.3), "병렬 — 지연은 합이 아니라 최댓값",
         size=10, color=DIM, align=PP_ALIGN.CENTER)

    ex = M + 2 * nw + Inches(0.7)
    rect(s, ex, y, CW - 2 * nw - Inches(0.7), Inches(1.55), CARD, ACCENT2)
    text(s, ex + Inches(0.28), y + Inches(0.26), CW - 2 * nw - Inches(1.26), Inches(1.2),
         [("exploit  (Opus 5.5)", {"size": 13, "bold": True, "font": MONO, "color": ACCENT2}),
          ("둘을 모두 받아 공격 경로를 엮고 전체 위험도를 매긴다. 확정 위협이 입구를 대지 않는 "
           "경로는 만들지 않는다.", {"size": 11, "color": MUTED, "line": 1.35})], space=5)

    y2 = Inches(4.0)
    text(s, M, y2, CW, Inches(0.3), "discover가 왜 필요했나 — 측정해서 발견한 구멍",
         size=13, bold=True, color=ACCENT)
    rect(s, M, y2 + Inches(0.4), CW, Inches(1.5), CARD2)
    text(s, M + Inches(0.4), y2 + Inches(0.6), CW - Inches(0.8), Inches(1.2),
         [("이전에는 AI에게 가는 소스가 Finding의 code_evidence 400자뿐이었다. "
           "룰이 안 터지면 전달되는 코드가 0줄이다.", {"size": 12.5, "color": TEXT}),
          ("squads-protocol/v4가 위협 0건으로 나온 건 AI가 읽고 안전하다고 판단한 게 아니라, "
           "읽을 게 없었던 것이다.", {"size": 12.5, "color": DANGER, "bold": True}),
          ("이제 소스를 직접 넘긴다. 토큰 예산은 Haiku의 100K 저가 구간 아래로 코드가 강제한다.",
           {"size": 12.5, "color": MUTED})], space=6)
    footnote(s, "비용 실측: squads v4(82K 토큰 소스)에서 discover 1회 $0.0145. 전체 분석은 $0.26 — discover 추가분은 약 $0.03.")
    return s


def s09_proof(prs):
    s = slide(prs)
    header(s, 9, "검증 — '탐지한다'가 아니라 '틀린 걸 안 낸다'", "같은 엔진, 같은 룰, 같은 모델. 입력만 다르다.")

    y = Inches(2.05)
    half = CW / 2 - Inches(0.18)

    rect(s, M, y, half, Inches(3.1), CARD, OK)
    text(s, M + Inches(0.35), y + Inches(0.28), half - Inches(0.7), Inches(0.35),
         "감사 완료된 프로덕션 코드", size=12, color=MUTED)
    text(s, M + Inches(0.35), y + Inches(0.62), half - Inches(0.7), Inches(0.4),
         "squads-protocol/v4", size=19, bold=True, font=MONO)
    text(s, M + Inches(0.35), y + Inches(1.15), half - Inches(0.7), Inches(1.7),
         [
             ("757 파일 · 36 instruction · 120 account · 60초", {"size": 12, "color": MUTED, "font": MONO}),
             ("정적 Finding 1건 · 위험도 low", {"size": 19, "bold": True, "color": OK}),
             ("AI 관찰 1건 · 기각 0건", {"size": 14, "bold": True, "color": TEXT}),
             ("그 1건이 TF-006이다. `close = rent_collector`이고 rent_collector는 "
              "`/// CHECK: can be any account.` — 감사받은 코드에서 우리가 찾은 전부이고, "
              "오탐은 없다.",
              {"size": 11, "color": MUTED, "line": 1.4}),
         ], space=8)

    rx = M + CW / 2 + Inches(0.18)
    rect(s, rx, y, half, Inches(3.1), CARD, DANGER)
    text(s, rx + Inches(0.35), y + Inches(0.28), half - Inches(0.7), Inches(0.35),
         "의도적으로 취약하게 만든 대조군", size=12, color=MUTED)
    text(s, rx + Inches(0.35), y + Inches(0.62), half - Inches(0.7), Inches(0.4),
         "samples/vault-vulnerable", size=19, bold=True, font=MONO)
    text(s, rx + Inches(0.35), y + Inches(1.15), half - Inches(0.7), Inches(1.7),
         [
             ("1 프로그램 · 6 instruction · 19 account", {"size": 12, "color": MUTED, "font": MONO}),
             ("정적 Finding 10건 · 위험도 critical", {"size": 19, "bold": True, "color": DANGER}),
             ("AI 관찰 3건 — 정적 룰 밖", {"size": 14, "bold": True, "color": TEXT}),
             ("unchecked 뺄셈 `total_deposited -= amount`, fee_bps 상한 없음, "
              "emergency_drain의 서명자-권한 미연결. 전부 룰이 못 보는 클래스다.",
              {"size": 11, "color": MUTED, "line": 1.4}),
         ], space=8)

    footnote(s, "두 결과 모두 Docker 컨테이너 안에서 재현했다. AI 관찰은 인용문이 실제 소스에 있는지 대조한 뒤에만 실리고, 실패하면 버린 내역을 부록에 적는다.\n같은 엔진을 감사받은 레포 4개(anchor · drift · squads · program-examples)에 돌린 전체 결과는 docs/tool-evaluation.md에 있다.")
    return s


def s10_report(prs):
    s = slide(prs)
    header(s, 10, "산출물 — 그대로 제출 가능한 감사 보고서", "A4 PDF, 11개 섹션. 모든 Finding에 파일·라인·코드 인용이 붙는다.")

    secs = [
        "1. Executive Summary", "2. Assessment Scope", "3. System Architecture",
        "4. Asset Identification", "5. Threat Identification (STRIDE)", "6. Attack Scenarios",
        "7. Security Findings", "8. Risk Assessment", "9. Remediation Plan",
        "10. Conclusion", "11. Appendix (탐지 방식 · 기각된 AI 주장)",
    ]
    y = Inches(2.0)
    cw = CW / 3 - Inches(0.16)
    for i, sec in enumerate(secs):
        col, row = i % 3, i // 3
        x = M + col * (cw + Inches(0.24))
        yy = y + row * Inches(0.62)
        rect(s, x, yy, cw, Inches(0.5), CARD)
        text(s, x + Inches(0.22), yy + Inches(0.13), cw - Inches(0.4), Inches(0.3), sec,
             size=11, color=TEXT)

    rect(s, M, Inches(4.9), CW, Inches(1.25), CARD2, WARN)
    text(s, M + Inches(0.42), Inches(5.1), CW - Inches(0.84), Inches(0.95),
         [
             ("보고서가 말하지 않는 것도 적는다", {"size": 13, "bold": True, "color": WARN}),
             ("섹션 2에 적용 범위 밖(산술 오버플로 · 계정 close/재초기화 · rent)을 명시하고, Finding 0건일 때는 \"안전하다\"가 아니라 \"구현된 5개 룰이 아무것도 찾지 못했다\"고 쓴다. mock 데이터로 생성하면 전 페이지에 워터마크가 강제된다.",
              {"size": 11.5, "color": MUTED, "line": 1.4}),
         ], space=5)
    footnote(s, "Jinja2 → WeasyPrint. code_evidence는 공격자가 내용을 정할 수 있는 문자열이므로 autoescape가 켜져 있다.")
    return s


def s11_stack(prs):
    s = slide(prs)
    header(s, 11, "기술 스택과 배포", "docker compose up 한 줄. clone · 분석 · AI · PDF 전부 컨테이너 안에서 검증 완료.")

    groups = [
        ("정적 분석", ACCENT, ["Rust 1.94", "syn 2 (visit/full)", "proc-macro2 span-locations", "walkdir · toml · clap"]),
        ("백엔드", ACCENT2, ["Python 3.15", "FastAPI · Pydantic v2", "SQLite (WAL, 영속)", "Jinja2 → WeasyPrint"]),
        ("AI", WARN, ["해석 — Opus 5.5", "탐지 — Haiku 5.5", "LangGraph 3노드 (병렬)", "JSON Schema 구조화 출력", "일일 호출 상한 (원자적)"]),
        ("프런트 · 배포", OK, ["Next.js 16 App Router", "TypeScript · Tailwind", "@xyflow/react 그래프", "Docker Compose 2서비스"]),
    ]
    y = Inches(2.0)
    cw = CW / 4 - Inches(0.18)
    for i, (title, col, items) in enumerate(groups):
        x = M + i * (cw + Inches(0.24))
        rect(s, x, y, cw, Inches(2.35), CARD)
        bar(s, x, y, cw, Inches(0.045), col)
        text(s, x + Inches(0.26), y + Inches(0.32), cw - Inches(0.5), Inches(0.3), title,
             size=14, bold=True, color=col)
        text(s, x + Inches(0.26), y + Inches(0.82), cw - Inches(0.5), Inches(1.4),
             [(it, {"size": 11, "color": MUTED}) for it in items], space=7)

    rect(s, M, Inches(4.75), CW, Inches(1.35), CARD2, ACCENT)
    text(s, M + Inches(0.42), Inches(4.95), CW - Inches(0.84), Inches(1.0),
         [
             ("배포", {"size": 12, "bold": True, "color": ACCENT}),
             ("cp .env.example .env  &&  docker compose up --build       # web :3000, api :8000",
              {"size": 13, "font": MONO, "color": TEXT}),
             ("다른 호스트로 올릴 때 고칠 파일은 .env 하나 — NEXT_PUBLIC_API · TF_CORS_ORIGINS · TF_AI_DAILY_LIMIT",
              {"size": 11, "color": MUTED}),
         ], space=5)
    footnote(s, "API 키가 붙은 엔드포인트는 접근 가능한 누구나 돈을 쓸 수 있다. TF_AI_DAILY_LIMIT이 요청 핸들러 아래, SQLite 단일 문장으로 원자적으로 걸린다.")
    return s


def s12_next(prs):
    s = slide(prs)
    header(s, 12, "한계와 다음 단계", "지금 못 하는 것을 먼저 적는다. 그래야 보고서를 믿을 수 있다.")

    y = Inches(2.05)
    half = CW / 2 - Inches(0.18)
    rect(s, M, y, half, Inches(3.3), CARD, WARN)
    text(s, M + Inches(0.35), y + Inches(0.3), half - Inches(0.7), Inches(0.35),
         "현재 한계", size=15, bold=True, color=WARN)
    lim = [
        "정적 룰 6종 — 나머지는 AI 관찰로 덮지만, 관찰은 확정이 아니다",
        "AI 관찰의 정밀도를 정답지로 측정하지 못했다. 샘플 3개를 손으로 읽었을 뿐",
        "정적 분석이라 런타임·경제 설계는 보지 못한다",
        "소스 토큰 예산(약 95K)을 넘는 대형 모노레포는 뒷부분 파일이 잘린다",
    ]
    yy = y + Inches(0.85)
    for t in lim:
        bar(s, M + Inches(0.35), yy + Inches(0.08), Inches(0.03), Inches(0.18), WARN)
        text(s, M + Inches(0.52), yy, half - Inches(0.9), Inches(0.5), t, size=12,
             color=MUTED, line=1.4)
        yy += Inches(0.58)

    rx = M + CW / 2 + Inches(0.18)
    rect(s, rx, y, half, Inches(3.3), CARD, ACCENT)
    text(s, rx + Inches(0.35), y + Inches(0.3), half - Inches(0.7), Inches(0.35),
         "다음 단계", size=15, bold=True, color=ACCENT)
    nxt = [
        "AI 관찰에서 반복 확인된 클래스를 TF-006처럼 정적 룰로 승격 (다음: 산술 오버플로)",
        "감사 보고서가 공개된 레포로 정답지를 만들어 정밀도·재현율 측정",
        "radar 재평가 — 템플릿별로 게이트를 통과하는 것만 선별 도입",
        "CI 연동 — PR마다 분석하고 Finding 증가 시 차단",
    ]
    yy = y + Inches(0.85)
    for t in nxt:
        bar(s, rx + Inches(0.35), yy + Inches(0.08), Inches(0.03), Inches(0.18), ACCENT)
        text(s, rx + Inches(0.52), yy, half - Inches(0.9), Inches(0.5), t, size=12,
             color=MUTED, line=1.4)
        yy += Inches(0.58)
    footnote(s, "")
    return s


def s13_end(prs):
    s = slide(prs)
    bar(s, Inches(0), H - Inches(0.09), W, Inches(0.09), ACCENT)
    text(s, M, Inches(2.6), CW, Inches(1.0), "SolveThreat", size=52, bold=True)
    text(s, M, Inches(3.65), CW, Inches(0.5),
         "GitHub 주소 하나로, 실행 없이, 근거가 붙은 Solana 보안 감사 보고서까지", size=19, color=TEXT)
    text(s, M, Inches(4.55), CW, Inches(0.9),
         [
             ("github.com/yyxcn/SolveThreat", {"size": 15, "font": MONO, "color": ACCENT}),
             ("docker compose up --build   →   localhost:3000", {"size": 13, "font": MONO, "color": MUTED}),
         ], space=8)
    text(s, M, Inches(5.9), CW, Inches(0.4), "Q & A", size=22, bold=True, color=MUTED)
    return s


def build():
    prs = Presentation()
    prs.slide_width, prs.slide_height = W, H
    for fn in (
        s01_title, s02_problem, s03_gap, s04_pipeline, s05_rules, s06_fp,
        s07_graph, s08_ai, s09_proof, s10_report, s11_stack, s12_next, s13_end,
    ):
        fn(prs)
    return prs


if __name__ == "__main__":
    out = Path(__file__).resolve().parents[1] / "docs" / "SolveThreat-발표자료.pptx"
    out.parent.mkdir(parents=True, exist_ok=True)
    build().save(out)
    print(f"Saved: {out}")
