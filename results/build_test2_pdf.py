#!/usr/bin/env python3
"""Render results/Test_II_content.md into Test_II_Problem_Analysis_and_Prototype.pdf.

Layout follows the lecturer's October 2026 specification:
  page 1  Front page
  page 2  1. Background  +  2. Context
  page 3  3. Problem statement + 4. Problem analysis (why exists -> causes -> effects)
  page 4  5. Research objectives (general + specific)
  page 5  6. Prototype (project, methodology, hypothesis/expected results, results)
  page 6  7. References

Every numbered section starts on its own page; the study must still fit in
five pages of content plus the cover, so content is trimmed to fit.
"""
import re
from pathlib import Path

from reportlab.lib import colors
from reportlab.lib.enums import TA_CENTER, TA_JUSTIFY, TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.platypus import (
    BaseDocTemplate, Frame, HRFlowable, Image, KeepTogether, PageBreak,
    PageTemplate, Paragraph, Spacer, Table, TableStyle,
)

ROOT = Path(__file__).resolve().parent
MD = ROOT / "Test_II_content.md"
LOGO = ROOT.parent / "proposal" / "assets" / "school_logo.jpg"
OUT = ROOT / "Test_II_Problem_Analysis_and_Prototype.pdf"

TITLE = (
    "An Automated Analysis of HTTP Security Header Implementation Across "
    "Popular Websites: Identifying Common Misconfigurations and Gaps in "
    "Web Security Posture"
)

ACCENT = colors.HexColor("#1f3a5f")
BODY = ParagraphStyle("Body", fontName="Times-Roman", fontSize=10.5, leading=13.6,
                      alignment=TA_JUSTIFY, spaceAfter=5)
BULLET = ParagraphStyle("Bullet", parent=BODY, alignment=TA_LEFT, leftIndent=14,
                        bulletIndent=2, spaceAfter=3)
H2 = ParagraphStyle("H2", fontName="Times-Bold", fontSize=12.5, leading=15,
                    spaceBefore=2, spaceAfter=5, textColor=colors.HexColor("#1a1a2e"))
H3 = ParagraphStyle("H3", fontName="Times-BoldItalic", fontSize=10.5, leading=13.5,
                    spaceBefore=6, spaceAfter=3, textColor=ACCENT)
REF = ParagraphStyle("Ref", fontName="Times-Roman", fontSize=9.5, leading=12.5,
                     alignment=TA_LEFT, leftIndent=16, firstLineIndent=-16, spaceAfter=4)
COVER_TITLE = ParagraphStyle("CoverTitle", fontName="Times-Bold", fontSize=14,
                             leading=18, alignment=TA_CENTER, spaceAfter=6)
COVER_SMALL = ParagraphStyle("CoverSmall", fontName="Times-Roman", fontSize=11,
                             leading=14.5, alignment=TA_CENTER, spaceAfter=2)


def md_inline(text: str) -> str:
    text = text.replace("α", "alpha")
    text = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", text)
    text = re.sub(r"\*(.+?)\*", r"<i>\1</i>", text)
    return text


def parse_markdown(path: Path):
    """Return a list of ('h2'|'h3'|'p'|'li'|'table', payload) blocks."""
    blocks, rows = [], []
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.rstrip()
        if not line.strip():
            if rows:
                blocks.append(("table", rows)); rows = []
            continue
        if line.startswith("## "):
            blocks.append(("h2", line[3:].strip()))
        elif line.startswith("### "):
            blocks.append(("h3", line[4:].strip()))
        elif line.startswith("- "):
            blocks.append(("li", line[2:].strip()))
        elif line.startswith("| "):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if not all(c.replace("-", "").isdigit() for c in cells):
                rows.append(cells)
        else:
            blocks.append(("p", line.strip()))
    if rows:
        blocks.append(("table", rows))
    return blocks


def parse_with_cover(path: Path):
    """Split parse_markdown output into the cover-page block group (the lines
    before the first '## ' heading) and the numbered body blocks."""
    blocks = parse_markdown(path)
    cover, rest = [], []
    seen_h2 = False
    for kind, payload in blocks:
        if kind == "h2" and not seen_h2:
            seen_h2 = True
            rest.append((kind, payload))
            continue
        (cover if not seen_h2 else rest).append((kind, payload))
    return cover, rest


MAPPING = {
    "Background and Context": ("1. Background and Context", 2),
    "Problem Statement": ("2. Problem Statement", 3),
    "Problem Analysis": ("3. Problem Analysis", 3),
    "Research Objectives": ("4. Research Objectives", 4),
    "Prototype": ("5. Prototype", 5),
    "References": ("6. References", None),  # flows on the last page, no forced break
}


def header_footer(canv, doc):
    if doc.page == 1:
        return
    canv.saveState()
    w, _h = A4
    canv.setFont("Times-Italic", 8.5)
    canv.setFillColor(colors.HexColor("#555555"))
    canv.drawString(18 * mm, A4[1] - 12 * mm,
                    "RM_2026-ii — Test II — Anayo Chibuike Anyafulu")
    canv.drawRightString(w - 18 * mm, A4[1] - 12 * mm, f"Page {doc.page}")
    canv.setStrokeColor(ACCENT)
    canv.setLineWidth(0.6)
    canv.line(18 * mm, A4[1] - 14 * mm, w - 18 * mm, A4[1] - 14 * mm)
    canv.restoreState()


def build_cover(story, title_text=TITLE):
    story.append(Spacer(1, 14 * mm))
    if LOGO.exists():
        story.append(Image(str(LOGO), width=30 * mm, height=29.5 * mm))
        story.append(Spacer(1, 5 * mm))
    story.append(Paragraph("UNIVERSIDADE SÃO TOMÁS DE MOÇAMBIQUE",
                           ParagraphStyle("U", parent=COVER_SMALL, fontName="Times-Bold",
                                          fontSize=14, leading=18)))
    story.append(Paragraph("Faculty of Computer Science", COVER_SMALL))
    story.append(Spacer(1, 4 * mm))
    story.append(HRFlowable(width="70%", thickness=1.1, color=ACCENT))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("TEST II: RESEARCH TOPIC, OBJECTIVES DEFINITION, "
                           "PROBLEM ANALYSIS AND PROTOTYPE",
                           ParagraphStyle("RP", parent=COVER_SMALL,
                                          fontName="Times-Bold", fontSize=12,
                                          textColor=ACCENT)))
    story.append(Spacer(1, 5 * mm))
    story.append(Paragraph(TITLE, COVER_TITLE))
    story.append(Spacer(1, 7 * mm))
    story.append(Paragraph("Prepared by:", COVER_SMALL))
    story.append(Paragraph("Anayo Chibuike Anyafulu",
                           ParagraphStyle("A", parent=COVER_SMALL,
                                          fontName="Times-Bold", fontSize=12)))
    story.append(Paragraph("Third-Year Computer Science Student", COVER_SMALL))
    story.append(Spacer(1, 6 * mm))
    story.append(Paragraph("Course: Research Methodology (RM_2026-ii)", COVER_SMALL))
    story.append(Paragraph("Maputo, Mozambique", COVER_SMALL))
    story.append(Paragraph("September 2026", COVER_SMALL))
    story.append(PageBreak())




DOC_W = A4[0] - 36 * mm  # usable width inside the 18 mm margins


def make_table_rows_fit(rows):
    """Give each table a sensible equal column width so nothing overflows."""
    n = len(rows[0])
    per = DOC_W / n
    return Table(
        [[Paragraph(md_inline(c), ParagraphStyle(
            "tc", fontName="Times-Bold" if i == 0 else "Times-Roman",
            fontSize=8.5, leading=10.5)) for c in r] for i, r in enumerate(rows)],
        colWidths=[per] * n, repeatRows=1,
        style=TableStyle([
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#9aa5b1")),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e8edf3")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("LEFTPADDING", (0, 0), (-1, -1), 4),
            ("RIGHTPADDING", (0, 0), (-1, -1), 4),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
        ]),
    )


def main():
    doc = BaseDocTemplate(
        str(OUT), pagesize=A4,
        leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=20 * mm, bottomMargin=18 * mm,
        title=TITLE, author="Anayo Chibuike Anyafulu",
        subject="Test II — RM_2026-ii, Universidade São Tomás de Moçambique",
    )
    frame = Frame(doc.leftMargin, doc.bottomMargin, doc.width, doc.height, id="main")
    doc.addPageTemplates([PageTemplate(id="page", frames=[frame], onPage=header_footer)])

    cover, blocks = parse_with_cover(MD)
    story = []
    build_cover(story)  # ends with a PageBreak onto a fresh page

    first_h2_done = False
    for kind, payload in blocks:
        if kind == "h2":
            label, page_no = MAPPING.get(payload, (payload, None))
            if page_no is not None and first_h2_done:
                story.append(PageBreak())
            first_h2_done = True
            story.append(Paragraph(label, H2))
            story.append(HRFlowable(width="100%", thickness=0.5, color=ACCENT,
                                    spaceAfter=5))
        elif kind == "h3":
            story.append(Paragraph(payload, H3))
        elif kind == "li":
            story.append(Paragraph(md_inline(payload), BULLET, bulletText="•"))
        elif kind == "table":
            header = [c.lower() for c in payload[0]]
            rows = payload[1:] if "region" in header or "sites" in header else payload
            story.append(KeepTogether(make_table_rows_fit(rows)))
            story.append(Spacer(1, 3))
        else:
            story.append(Paragraph(md_inline(payload), BODY))

    doc.build(story)
    print(f"wrote {OUT}")


if __name__ == "__main__":
    main()
