"""Professional PDF Security Assessment Report generator using ReportLab + Matplotlib."""

from __future__ import annotations

import io
from collections import Counter
from pathlib import Path
from xml.sax.saxutils import escape

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import Image, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from mantis.executive_summary import clean_text, structured_for_record
from mantis.models import ScanEvent, ScanRecord, Severity

SEV_COLORS = {
    "CRITICAL": "#DC2626",
    "HIGH": "#EA580C",
    "MEDIUM": "#D97706",
    "LOW": "#2563EB",
    "INFO": "#64748B",
}


def _make_charts_png(record: ScanRecord) -> bytes:
    """Render a side-by-side Severity Distribution & Findings by Scanner chart PNG."""
    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(9.2, 3.0), dpi=180)
    fig.patch.set_facecolor("white")

    # Left: Severity breakdown
    sevs = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    counts = [record.summary.severity_counts.get(s, 0) for s in sevs]
    bar_colors = [SEV_COLORS[s] for s in sevs]
    y_pos = range(len(sevs))
    bars = ax1.barh(y_pos, counts, color=bar_colors, height=0.58)
    ax1.set_yticks(list(y_pos))
    ax1.set_yticklabels(sevs, fontsize=8.5, fontweight="bold", color="#334155")
    ax1.invert_yaxis()
    ax1.set_title("Findings by Severity", fontsize=10, fontweight="bold", color="#0F172A", pad=8)
    ax1.spines["top"].set_visible(False)
    ax1.spines["right"].set_visible(False)
    ax1.spines["left"].set_color("#CBD5E1")
    ax1.spines["bottom"].set_color("#CBD5E1")
    ax1.tick_params(axis="x", labelsize=8, colors="#475569")
    max_c = max(counts) if any(counts) else 1
    ax1.set_xlim(0, max_c * 1.25 + 0.5)
    for bar, c in zip(bars, counts):
        ax1.text(bar.get_width() + max_c * 0.03 + 0.08, bar.get_y() + bar.get_height() / 2, str(c), va="center", fontsize=8.5, fontweight="bold", color="#0F172A")

    # Right: Findings by Scanner
    scanner_counts = Counter()
    for f in record.findings:
        scanner_counts[f.scanner] += 1
    if not scanner_counts:
        scanner_counts["none"] = 0
    sc_labels = list(scanner_counts.keys())
    sc_vals = list(scanner_counts.values())
    ax2.bar(range(len(sc_labels)), sc_vals, color="#0F766E", width=0.52)
    ax2.set_xticks(range(len(sc_labels)))
    ax2.set_xticklabels(sc_labels, fontsize=8, rotation=20, ha="right", color="#334155")
    ax2.set_title("Findings by Scanner", fontsize=10, fontweight="bold", color="#0F172A", pad=8)
    ax2.spines["top"].set_visible(False)
    ax2.spines["right"].set_visible(False)
    ax2.spines["left"].set_color("#CBD5E1")
    ax2.spines["bottom"].set_color("#CBD5E1")
    ax2.tick_params(axis="y", labelsize=8, colors="#475569")
    max_s = max(sc_vals) if any(sc_vals) else 1
    ax2.set_ylim(0, max_s * 1.25 + 0.5)
    for idx, val in enumerate(sc_vals):
        ax2.text(idx, val + max_s * 0.03 + 0.08, str(val), ha="center", fontsize=8.5, fontweight="bold", color="#0F172A")

    plt.tight_layout(pad=1.6)
    buf = io.BytesIO()
    fig.savefig(buf, format="png", dpi=180, facecolor="white")
    plt.close(fig)
    return buf.getvalue()


def generate_pdf_report(record: ScanRecord, events: list[ScanEvent], output_path: Path) -> Path:
    """Generate a clean, structured DevSecOps assessment PDF report."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(output_path),
        pagesize=letter,
        leftMargin=0.65 * inch,
        rightMargin=0.65 * inch,
        topMargin=0.65 * inch,
        bottomMargin=0.65 * inch,
        title=f"Mantis Security Assessment Report - {record.target}",
    )

    styles = getSampleStyleSheet()
    title_style = ParagraphStyle("MTitle", parent=styles["Title"], fontName="Helvetica-Bold", fontSize=20, textColor=colors.HexColor("#0F172A"), alignment=0, spaceAfter=4)
    sub_style = ParagraphStyle("MSub", parent=styles["Normal"], fontName="Helvetica", fontSize=9.5, textColor=colors.HexColor("#475569"), spaceAfter=12)
    h2_style = ParagraphStyle("MH2", parent=styles["Heading2"], fontName="Helvetica-Bold", fontSize=12.5, textColor=colors.HexColor("#0F172A"), spaceBefore=14, spaceAfter=6)
    body_style = ParagraphStyle("MBody", parent=styles["Normal"], fontName="Helvetica", fontSize=9, leading=13, textColor=colors.HexColor("#1E293B"))
    small_style = ParagraphStyle("MSmall", parent=styles["Normal"], fontName="Helvetica", fontSize=8, leading=11, textColor=colors.HexColor("#334155"))
    mono_style = ParagraphStyle("MMono", parent=styles["Normal"], fontName="Courier", fontSize=7.5, leading=10, textColor=colors.HexColor("#334155"))

    story = []

    # Header banner
    story.append(Paragraph("MANTIS SECURITY ASSESSMENT REPORT", title_style))
    story.append(
        Paragraph(
            f"Autonomous DevSecOps Pipeline &bull; Scan ID: <b>{escape(record.id)}</b> &bull; Completed: {escape(record.completed_at or record.created_at)}",
            sub_style,
        )
    )

    # Metadata summary table
    meta_val_style = ParagraphStyle(
        "MMetaVal",
        parent=styles["Normal"],
        fontName="Helvetica",
        fontSize=8.2,
        leading=10.5,
        textColor=colors.HexColor("#0F172A"),
    )
    auth_mode = record.authorization.mode.value if record.authorization else "unknown"
    auth_note = "Authorized Full Assessment" if (record.authorization and record.authorization.allowed_active) else "Passive Recon Only (Unconfirmed Public Target)"
    meta_rows = [
        ["Target", Paragraph(escape(record.target), meta_val_style), "Risk Rating", Paragraph(escape(f"{record.summary.risk_rating} ({record.summary.risk_score}/100)"), meta_val_style)],
        ["Classification", Paragraph(escape(record.target_type.value if record.target_type else "unknown"), meta_val_style), "Total Findings", Paragraph(escape(str(record.summary.total_findings)), meta_val_style)],
        ["Authorization Gate", Paragraph(escape(f"{auth_mode} ({auth_note})"), meta_val_style), "Duration", Paragraph(escape(f"{record.duration_seconds or 0:.1f}s"), meta_val_style)],
        ["Scanners Executed", Paragraph(escape(", ".join(record.summary.scanners_executed) or "none"), meta_val_style), "Agent Engine", Paragraph(escape(record.summary.ai_provider), meta_val_style)],
    ]
    meta_tbl = Table(meta_rows, colWidths=[1.35 * inch, 2.85 * inch, 1.15 * inch, 1.85 * inch])
    meta_tbl.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F1F5F9")),
                ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#F1F5F9")),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTNAME", (2, 0), (2, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.2),
                ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ("LEFTPADDING", (0, 0), (-1, -1), 6),
                ("RIGHTPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    story.append(meta_tbl)
    story.append(Spacer(1, 10))

    # Executive Summary
    story.append(Paragraph("Executive Summary", h2_style))
    structured = structured_for_record(record)
    if structured:
        risk = record.summary.risk_rating
        risk_color = SEV_COLORS.get(risk, SEV_COLORS["INFO"])
        verdict_style = ParagraphStyle(
            "MVerdict", parent=body_style, fontName="Helvetica-Bold",
            fontSize=12, leading=16, textColor=colors.HexColor("#0F172A"), spaceAfter=9,
        )
        bullet_style = ParagraphStyle(
            "MSummaryBullet", parent=body_style, leftIndent=13, firstLineIndent=-13, spaceAfter=4,
        )
        story.append(Paragraph(
            f'<font color="{risk_color}" size="8.5">{escape(risk.title())} risk</font>'
            f'<br/>{escape(clean_text(structured.verdict, record.target))}',
            verdict_style,
        ))
        for idx, point in enumerate(structured.key_points):
            sev = (
                structured.key_point_severities[idx].value
                if idx < len(structured.key_point_severities)
                else "INFO"
            )
            story.append(Paragraph(
                f'<font color="{SEV_COLORS.get(sev, SEV_COLORS["INFO"])}">&#8226;</font>'
                f'&nbsp;&nbsp;{escape(clean_text(point, record.target))}',
                bullet_style,
            ))
        if structured.top_fixes:
            story.append(Spacer(1, 5))
            story.append(Paragraph("<b>Top Fixes</b>", bullet_style))
            for idx, item in enumerate(structured.top_fixes, 1):
                story.append(Paragraph(
                    f"{idx}.&nbsp;&nbsp;{escape(clean_text(item, record.target))}", bullet_style
                ))
        story.append(Spacer(1, 5))
        story.append(Paragraph("<b>Full Details</b>", bullet_style))
        story.append(Paragraph(escape(clean_text(structured.details, record.target)), body_style))
    else:
        story.append(Paragraph(escape(clean_text(record.summary.executive_summary or "No summary available.", record.target)), body_style))

    posture = record.summary.container_posture
    if posture:
        story.append(Spacer(1, 8))
        story.append(Paragraph("<b>Container Posture</b>", body_style))
        rows = [["Layer", "Status", "Critical", "High", "Medium", "Low", "Info", "Total"]]
        status_labels = {
            "at_risk": "At risk",
            "needs_review": "Needs review",
            "informational": "Informational",
            "clean": "No issues",
            "not_checked": "Not checked",
        }
        for layer in posture.get("layers", []):
            counts = layer.get("severity_counts", {})
            checked = layer.get("status") != "not_checked"
            rows.append([
                layer.get("label", ""),
                status_labels.get(layer.get("status"), layer.get("status", "")),
                *[str(counts.get(s, 0)) if checked else "-" for s in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")],
                str(layer.get("total", 0)) if checked else "-",
            ])
        ptbl = Table(rows, colWidths=[1.3*inch, 1.3*inch, 0.75*inch, 0.7*inch, 0.8*inch, 0.65*inch, 0.6*inch, 0.7*inch])
        ptbl.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#F1F5F9")),
            ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("TEXTCOLOR", (0, 0), (-1, -1), colors.HexColor("#0F172A")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(ptbl)

    # Charts
    story.append(Spacer(1, 10))
    chart_png = _make_charts_png(record)
    story.append(Image(io.BytesIO(chart_png), width=7.1 * inch, height=2.3 * inch))

    # Recon Fingerprint
    if record.recon:
        story.append(Paragraph("Reconnaissance &amp; Stack Fingerprint", h2_style))
        stack_str = ", ".join(record.recon.detected_stack) or "None detected"
        recon_rows = [
            ["Detected Stack", Paragraph(escape(stack_str), small_style)],
            ["Frameworks / Languages", Paragraph(escape(", ".join(record.recon.frameworks + record.recon.languages) or "N/A"), small_style)],
            ["Manifests / Dockerfiles", Paragraph(escape(", ".join(record.recon.manifests + record.recon.dockerfile_paths) or "N/A"), small_style)],
            ["Notes", Paragraph(escape(" | ".join(record.recon.notes) or "Standard recon completed."), small_style)],
        ]
        rtbl = Table(recon_rows, colWidths=[1.6 * inch, 5.6 * inch])
        rtbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F8FAFC")),
                    ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(rtbl)

    # Findings Detail Table
    story.append(PageBreak())
    story.append(Paragraph(f"Prioritized Findings ({len(record.findings)} total)", h2_style))
    if not record.findings:
        story.append(Paragraph("No security findings were reported for this assessment.", body_style))
    else:
        f_rows = [["Severity", "Scanner", "Finding & Location", "Remediation"]]
        for f in record.findings[:60]:
            sev_hex = SEV_COLORS.get(f.severity.value, "#64748B")
            scanners_txt = ", ".join(f.scanners or [f.scanner])
            title_cell = Paragraph(
                f"<b>{escape(f.title[:110])}</b><br/><font color='#475569'>{escape(f.rule_id)} &bull; {escape(f.location[:90])}</font>",
                small_style,
            )
            rem_cell = Paragraph(escape((f.remediation or f.description)[:220]), small_style)
            f_rows.append(
                [
                    Paragraph(f"<font color='{sev_hex}'><b>{f.severity.value}</b></font>", small_style),
                    Paragraph(escape(scanners_txt), small_style),
                    title_cell,
                    rem_cell,
                ]
            )
        ftbl = Table(f_rows, colWidths=[0.78 * inch, 0.95 * inch, 2.85 * inch, 2.62 * inch], repeatRows=1)
        ftbl.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#0F172A")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.2),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#CBD5E1")),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]
            )
        )
        story.append(ftbl)

    # Container lifecycle and scanner audit trail
    cmd_events = [
        e for e in events
        if e.event_type.value in {"container_lifecycle", "command_start", "command_output", "command_complete", "auth_decision"}
        or (e.event_type.value == "agent_thought" and e.metadata.get("stage") == "before_command")
    ]
    if cmd_events:
        story.append(Spacer(1, 12))
        story.append(Paragraph("Scanner &amp; Authorization Audit Trail", h2_style))
        audit_style = ParagraphStyle("AuditMono", parent=mono_style, wordWrap="CJK", leftIndent=8, spaceAfter=2)

        def pdf_lines(text: str) -> str:
            return escape(text).replace("\n", "<br/>")

        ends = {
            e.metadata.get("lifecycle_id"): e
            for e in cmd_events if e.metadata.get("lifecycle_phase") == "end"
        }
        for ev in cmd_events:
            meta = ev.metadata or {}
            phase = meta.get("lifecycle_phase")
            if phase == "end":
                continue
            heading = f"[{escape(ev.timestamp[:19])}] <b>{escape(ev.title)}</b>"
            if phase == "start":
                story.append(Spacer(1, 7))
                story.append(Paragraph(heading, mono_style))
                story.append(Paragraph("Reasoning: " + pdf_lines(ev.detail), audit_style))
                end = ends.get(meta.get("lifecycle_id"))
                commands = (end.metadata.get("commands") if end else None) or meta.get("commands") or []
                for command in commands:
                    label = "Equivalent command: " if meta.get("equivalent") else "Command: "
                    story.append(Paragraph(label + pdf_lines(str(command)), audit_style))
                if end:
                    suffix = f"Output ({escape(str(end.metadata.get('status', 'completed')))}, {escape(str(end.metadata.get('duration_s', 0)))}s):"
                    story.append(Paragraph(suffix, audit_style))
                    story.append(Paragraph(pdf_lines(end.detail), audit_style))
                else:
                    story.append(Paragraph("Output: no completion recorded.", audit_style))
            elif ev.event_type.value == "command_start":
                container = meta.get("container_name") or meta.get("container_id")
                location = f" inside {escape(str(container))}" if container else ""
                story.append(Spacer(1, 5))
                story.append(Paragraph(heading + location, mono_style))
                story.append(Paragraph("Command: " + pdf_lines(str(meta.get("command") or ev.detail)), audit_style))
            elif ev.event_type.value == "command_output":
                # Scanner output is already summarized in findings; avoid duplicating large payloads.
                continue
            else:
                story.append(Paragraph(heading + " — " + pdf_lines(ev.detail), audit_style))

    doc.build(story)
    return output_path
