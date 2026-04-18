# backend/pdf_report.py
# Author: 4f4d
#
# Generates a professional PDF incident report from a report dict.
# Uses reportlab for PDF generation — lightweight, no system deps.
# Called by the GET /report/{session_id}/pdf endpoint in main.py.

from __future__ import annotations
import io
import logging
from datetime import datetime
from typing import Optional

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib.units import mm, inch
from reportlab.platypus import (
    SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
    HRFlowable, PageBreak,
)
from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT

logger = logging.getLogger(__name__)

# ── Color palette ─────────────────────────────────────────────────────────────
DARK_BG    = colors.HexColor("#0f0f23")
ACCENT     = colors.HexColor("#00d4ff")
DANGER     = colors.HexColor("#ff4444")
WARNING    = colors.HexColor("#ffaa00")
SUCCESS    = colors.HexColor("#00ff88")
MUTED      = colors.HexColor("#8892b0")
WHITE      = colors.white
BLACK      = colors.black
HEADER_BG  = colors.HexColor("#1a1a3e")
ROW_ALT    = colors.HexColor("#f5f5fa")


def generate_pdf(report: dict) -> bytes:
    """
    Generate a professional PDF incident report.

    Args:
        report: dict matching the IncidentReport schema.

    Returns:
        PDF file content as bytes, ready to serve via HTTP response.
    """
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=A4,
        leftMargin=20 * mm,
        rightMargin=20 * mm,
        topMargin=25 * mm,
        bottomMargin=20 * mm,
        title=f"MIRAGE Incident Report — {report.get('session_id', 'unknown')}",
        author="MIRAGE Honeypot Framework (4f4d)",
    )

    styles = getSampleStyleSheet()

    # ── Custom styles ─────────────────────────────────────────────────────
    styles.add(ParagraphStyle(
        name="ReportTitle",
        fontSize=22,
        leading=28,
        textColor=HEADER_BG,
        alignment=TA_CENTER,
        spaceAfter=4 * mm,
        fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        name="ReportSubtitle",
        fontSize=11,
        leading=14,
        textColor=MUTED,
        alignment=TA_CENTER,
        spaceAfter=8 * mm,
    ))
    styles.add(ParagraphStyle(
        name="SectionHeader",
        fontSize=14,
        leading=18,
        textColor=HEADER_BG,
        spaceBefore=6 * mm,
        spaceAfter=3 * mm,
        fontName="Helvetica-Bold",
    ))
    styles.add(ParagraphStyle(
        name="BodyText2",
        fontSize=10,
        leading=14,
        textColor=BLACK,
        spaceAfter=2 * mm,
    ))
    styles.add(ParagraphStyle(
        name="BulletItem",
        fontSize=10,
        leading=14,
        textColor=BLACK,
        leftIndent=10 * mm,
        bulletIndent=5 * mm,
        spaceAfter=1 * mm,
    ))

    elements: list = []

    # ── Header / Title ────────────────────────────────────────────────────
    elements.append(Paragraph("🕸 MIRAGE — Incident Report", styles["ReportTitle"]))

    session_id = report.get("session_id", "unknown")
    generated  = report.get("generated_at", datetime.utcnow().isoformat())
    elements.append(Paragraph(
        f"Session: {session_id}<br/>Generated: {generated}",
        styles["ReportSubtitle"],
    ))

    elements.append(HRFlowable(
        width="100%", thickness=1, color=ACCENT,
        spaceAfter=4 * mm, spaceBefore=2 * mm,
    ))

    # ── Executive Summary ─────────────────────────────────────────────────
    elements.append(Paragraph("Executive Summary", styles["SectionHeader"]))
    elements.append(Paragraph(
        report.get("summary", "No summary available."),
        styles["BodyText2"],
    ))

    # ── Session Metadata Table ────────────────────────────────────────────
    elements.append(Paragraph("Session Details", styles["SectionHeader"]))

    src_ip   = report.get("src_ip", "?")
    start    = report.get("started_at", "?")
    end      = report.get("ended_at", "?")
    duration = report.get("duration_seconds", 0)
    score    = report.get("risk_score", 0.0)

    mins, secs = divmod(duration, 60)

    # Score color coding
    if score >= 7.0:
        score_color = "#ff4444"
    elif score >= 4.0:
        score_color = "#ffaa00"
    else:
        score_color = "#00ff88"

    meta_data = [
        ["Field", "Value"],
        ["Source IP", src_ip],
        ["Session ID", session_id],
        ["Started At", str(start)],
        ["Ended At", str(end)],
        ["Duration", f"{mins}m {secs}s"],
        ["Risk Score", f"{score:.1f} / 10.0"],
    ]

    meta_table = Table(meta_data, colWidths=[45 * mm, 120 * mm])
    meta_table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
        ("TEXTCOLOR",  (0, 0), (-1, 0), WHITE),
        ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
        ("FONTSIZE",   (0, 0), (-1, -1), 10),
        ("FONTNAME",   (0, 1), (0, -1), "Helvetica-Bold"),
        ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ROW_ALT]),
        ("GRID",       (0, 0), (-1, -1), 0.5, MUTED),
        ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING",   (0, 0), (-1, -1), 6),
    ]))
    elements.append(meta_table)

    # ── Attacker Profile ──────────────────────────────────────────────────
    profile = report.get("attacker_profile")
    if profile:
        elements.append(Paragraph("Attacker Profile", styles["SectionHeader"]))

        skill = profile.get("skill_level", "unknown")
        goal  = profile.get("goal", "unknown")
        tools = profile.get("tools", [])

        profile_data = [
            ["Attribute", "Value"],
            ["Skill Level", skill.replace("_", " ").title()],
            ["Assessed Goal", goal.replace("_", " ").title()],
            ["Tools / Techniques", ", ".join(tools) if tools else "None detected"],
        ]

        prof_table = Table(profile_data, colWidths=[45 * mm, 120 * mm])
        prof_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("TEXTCOLOR",  (0, 0), (-1, 0), WHITE),
            ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",   (0, 0), (-1, -1), 10),
            ("FONTNAME",   (0, 1), (0, -1), "Helvetica-Bold"),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ROW_ALT]),
            ("GRID",       (0, 0), (-1, -1), 0.5, MUTED),
            ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ("LEFTPADDING",   (0, 0), (-1, -1), 6),
        ]))
        elements.append(prof_table)

    # ── Indicators of Compromise ──────────────────────────────────────────
    iocs = report.get("iocs", [])
    if iocs:
        elements.append(Paragraph("Indicators of Compromise (IOCs)", styles["SectionHeader"]))
        for ioc in iocs:
            elements.append(Paragraph(f"• {ioc}", styles["BulletItem"]))

    # ── Protocol Routing ──────────────────────────────────────────────────
    protocol_routing = report.get("protocol_routing", [])
    if protocol_routing:
        elements.append(Paragraph("Protocol Routing Analysis", styles["SectionHeader"]))
        pr_data = [["Protocol", "Purpose", "Events", "Commands"]]
        for pr in protocol_routing:
            name = pr.get("name", pr.get("protocol", "?"))
            purpose = pr.get("purpose", "?")
            ecount = str(pr.get("event_count", 0))
            cmds = pr.get("commands", [])
            cmd_str = "; ".join(cmds[:3])
            if len(cmds) > 3:
                cmd_str += f" (+{len(cmds)-3} more)"
            if len(cmd_str) > 60:
                cmd_str = cmd_str[:57] + "..."
            pr_data.append([name, purpose, ecount, cmd_str or "—"])

        pr_table = Table(pr_data, colWidths=[30 * mm, 35 * mm, 15 * mm, 80 * mm])
        pr_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("TEXTCOLOR",  (0, 0), (-1, 0), WHITE),
            ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",   (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ROW_ALT]),
            ("GRID",       (0, 0), (-1, -1), 0.5, MUTED),
            ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ("LEFTPADDING",   (0, 0), (-1, -1), 4),
        ]))
        elements.append(pr_table)

    # ── Canary Tokens ─────────────────────────────────────────────────────
    canary_tokens = report.get("canary_tokens", [])
    if canary_tokens:
        elements.append(Paragraph("Canary Tokens Triggered", styles["SectionHeader"]))
        for ct in canary_tokens:
            if isinstance(ct, str):
                elements.append(Paragraph(f"• {ct}", styles["BulletItem"]))
            elif isinstance(ct, dict):
                t_path = ct.get("path", ct.get("command", "?"))
                elements.append(Paragraph(f"• {t_path}", styles["BulletItem"]))

    # ── Event Timeline (abbreviated) ──────────────────────────────────────
    timeline = report.get("timeline", [])
    if timeline:
        elements.append(Paragraph("Event Timeline", styles["SectionHeader"]))

        # Show max 30 rows, link to full log if longer
        display = timeline[:30]
        tl_data = [["Time", "Event Type", "Detail"]]
        for entry in display:
            ts = entry.get("timestamp", "?")
            # Show only HH:MM:SS from ISO timestamp
            if "T" in str(ts):
                ts = str(ts).split("T")[1][:8]
            etype = entry.get("event_type", "?")
            detail = str(entry.get("detail", ""))[:60]
            tl_data.append([ts, etype, detail])

        tl_table = Table(tl_data, colWidths=[25 * mm, 40 * mm, 95 * mm])
        tl_table.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), HEADER_BG),
            ("TEXTCOLOR",  (0, 0), (-1, 0), WHITE),
            ("FONTNAME",   (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE",   (0, 0), (-1, -1), 8),
            ("ROWBACKGROUNDS", (0, 1), (-1, -1), [WHITE, ROW_ALT]),
            ("GRID",       (0, 0), (-1, -1), 0.5, MUTED),
            ("VALIGN",     (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 2),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
            ("LEFTPADDING",   (0, 0), (-1, -1), 3),
        ]))
        elements.append(tl_table)

        if len(timeline) > 30:
            elements.append(Paragraph(
                f"<i>… showing 30 of {len(timeline)} events. See JSONL log for full timeline.</i>",
                styles["BodyText2"],
            ))

    # ── Recommended Actions ───────────────────────────────────────────────
    actions = report.get("recommended_actions", [])
    if actions:
        elements.append(Paragraph("Recommended Defensive Actions", styles["SectionHeader"]))
        for i, action in enumerate(actions, 1):
            elements.append(Paragraph(f"{i}. {action}", styles["BulletItem"]))

    # ── Footer ────────────────────────────────────────────────────────────
    elements.append(Spacer(1, 10 * mm))
    elements.append(HRFlowable(
        width="100%", thickness=0.5, color=MUTED,
        spaceAfter=3 * mm,
    ))
    elements.append(Paragraph(
        "Generated by MIRAGE Honeypot Framework — Hack.IT@BVP 3.0<br/>"
        "This report is auto-generated and should be reviewed by a security analyst.",
        ParagraphStyle(
            name="Footer",
            fontSize=8,
            leading=11,
            textColor=MUTED,
            alignment=TA_CENTER,
        ),
    ))

    # ── Build PDF ─────────────────────────────────────────────────────────
    doc.build(elements)
    pdf_bytes = buffer.getvalue()
    buffer.close()

    logger.info(f"[pdf] Generated {len(pdf_bytes)} byte PDF for session {session_id}")
    return pdf_bytes
