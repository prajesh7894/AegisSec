from datetime import UTC, datetime
import html
import io
import uuid

from reportlab.graphics.charts.piecharts import Pie
from reportlab.graphics.shapes import Drawing
from reportlab.lib import colors
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import inch
from reportlab.platypus import PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.models.scan import Scan
from app.services.report_service import compute_owasp_compliance


def add_header_footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 9)
    canvas.setFillColor(colors.HexColor("#71717a"))
    canvas.drawString(inch, 0.5 * inch, f"AegisSec Enterprise v2.0 | Generated: {datetime.now(UTC).strftime('%Y-%m-%d %H:%M UTC')}")
    canvas.drawRightString(7.5 * inch, 0.5 * inch, f"Page {doc.page}")

    accent = colors.HexColor("#0284c7")
    canvas.setStrokeColor(accent)
    canvas.setLineWidth(1)
    canvas.line(inch, 10.5 * inch, 7.5 * inch, 10.5 * inch)
    canvas.restoreState()


def generate_ai_summary(scan: Scan) -> str:
    active_findings = [
        f for f in scan.findings if getattr(f, "triage_status", "open") not in {"resolved", "accepted_risk"}
    ]
    resolved_count = len(scan.findings) - len(active_findings)
    critical_count = sum(1 for f in active_findings if f.severity == "critical")
    high_count = sum(1 for f in active_findings if f.severity == "high")

    if not scan.findings:
        return (
            f"AegisSec's security engine analysis of '{scan.name}' reveals a strong security posture "
            "with no immediate vulnerabilities detected. Continuous monitoring is recommended."
        )

    summary = (
        f"AegisSec's assessment engine recorded {len(scan.findings)} total finding(s) across '{scan.name}' "
        f"({len(active_findings)} active, {resolved_count} resolved/accepted). "
    )
    if scan.risk_score >= 70:
        summary += (
            f"Active risk posture is critical ({scan.risk_score}/100), driven by {critical_count} critical "
            f"and {high_count} high-severity open findings. Immediate remediation is recommended. "
        )
    elif scan.risk_score >= 40:
        summary += (
            f"Active risk posture is moderate ({scan.risk_score}/100), with {high_count} high-severity "
            "weaknesses requiring scheduled patching. "
        )
    else:
        summary += f"Active risk posture is low ({scan.risk_score}/100). "

    mitre_tags = list({f.mitre_attack for f in active_findings if f.mitre_attack})
    if mitre_tags:
        summary += f"Mapped MITRE ATT&CK techniques include: {', '.join(mitre_tags[:3])}. "
    return summary


def generate_pdf_report(scan: Scan) -> bytes:
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(
        buffer,
        pagesize=letter,
        rightMargin=50,
        leftMargin=50,
        topMargin=72,
        bottomMargin=72,
    )

    styles = getSampleStyleSheet()
    ink_dark = colors.HexColor("#09090b")
    brand_accent = colors.HexColor("#0284c7")
    critical_color = colors.HexColor("#dc2626")
    high_color = colors.HexColor("#ea580c")
    medium_color = colors.HexColor("#eab308")
    low_color = colors.HexColor("#0284c7")
    info_color = colors.HexColor("#71717a")

    styles.add(ParagraphStyle(name="TitlePage", parent=styles["Heading1"], fontSize=28, textColor=ink_dark, alignment=1, spaceAfter=12))
    styles.add(ParagraphStyle(name="SubtitlePage", parent=styles["Normal"], fontSize=15, textColor=brand_accent, alignment=1, spaceAfter=36))
    styles.add(ParagraphStyle(name="SectionHeader", parent=styles["Heading2"], fontSize=16, textColor=ink_dark, spaceBefore=16, spaceAfter=8))
    styles.add(ParagraphStyle(name="Metadata", parent=styles["Normal"], fontSize=11, leading=16))
    styles.add(
        ParagraphStyle(
            name="AISummary",
            parent=styles["Normal"],
            fontSize=10,
            leading=15,
            textColor=colors.HexColor("#27272a"),
            spaceAfter=16,
            backColor=colors.HexColor("#f4f4f5"),
            borderPadding=10,
            borderColor=colors.HexColor("#d4d4d8"),
            borderWidth=1,
        )
    )
    styles.add(ParagraphStyle(name="FindingTitle", parent=styles["Heading3"], fontSize=13, textColor=brand_accent, spaceBefore=14, spaceAfter=6))
    styles.add(ParagraphStyle(name="FindingLabel", parent=styles["Normal"], fontName="Helvetica-Bold", fontSize=9))
    styles.add(ParagraphStyle(name="FindingValue", parent=styles["Normal"], fontSize=9, leading=13))
    styles.add(
        ParagraphStyle(
            name="EvidenceBlock",
            parent=styles["Normal"],
            fontName="Courier",
            fontSize=8.5,
            textColor=colors.HexColor("#0c4a6e"),
            backColor=colors.HexColor("#f8fafc"),
            leftIndent=8,
            rightIndent=8,
            spaceBefore=4,
            spaceAfter=4,
            borderWidth=0.75,
            borderColor=colors.HexColor("#cbd5e1"),
            borderPadding=6,
        )
    )

    Story = []

    # Cover Page
    Story.append(Spacer(1, 2 * inch))
    Story.append(Paragraph("AegisSec", styles["TitlePage"]))
    Story.append(Paragraph("Security Assessment & Compliance Report", styles["SubtitlePage"]))

    target_val = html.escape(scan.target.value if scan.target else "Unknown Target")
    scan_name = html.escape(scan.name)
    report_id = f"RPT-{uuid.uuid4().hex[:8].upper()}"

    Story.append(Paragraph(f"<b>Target:</b> {target_val}", styles["Metadata"]))
    Story.append(Paragraph(f"<b>Scan Name:</b> {scan_name}", styles["Metadata"]))
    Story.append(Paragraph(f"<b>Scan ID:</b> #{scan.id}", styles["Metadata"]))
    Story.append(Paragraph(f"<b>Report ID:</b> {report_id}", styles["Metadata"]))
    Story.append(Paragraph(f"<b>Active Risk Score:</b> {scan.risk_score}/100", styles["Metadata"]))
    Story.append(Paragraph(f"<b>Generated On:</b> {datetime.now(UTC).strftime('%B %d, %Y - %H:%M:%S UTC')}", styles["Metadata"]))
    Story.append(PageBreak())

    # Executive Dashboard
    Story.append(Paragraph("Executive Dashboard", styles["SectionHeader"]))
    ai_summary = html.escape(generate_ai_summary(scan))
    Story.append(Paragraph(f"<b>Executive Risk Summary:</b><br/>{ai_summary}", styles["AISummary"]))

    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in scan.findings:
        sev = f.severity.lower()
        if sev in sev_counts:
            sev_counts[sev] += 1

    if any(v > 0 for v in sev_counts.values()):
        d = Drawing(400, 175)
        pie = Pie()
        pie.x = 135
        pie.y = 15
        pie.width = 130
        pie.height = 130
        pie.data = [sev_counts["critical"], sev_counts["high"], sev_counts["medium"], sev_counts["low"], sev_counts["info"]]
        pie.labels = ["Critical", "High", "Medium", "Low", "Info"]
        pie.slices[0].fillColor = critical_color
        pie.slices[1].fillColor = high_color
        pie.slices[2].fillColor = medium_color
        pie.slices[3].fillColor = low_color
        pie.slices[4].fillColor = info_color
        for i, val in enumerate(pie.data):
            if val == 0:
                pie.labels[i] = ""
        d.add(pie)
        Story.append(d)

    # OWASP Top 10:2021 Compliance Readiness Table
    Story.append(Paragraph("OWASP Top 10:2021 Compliance Readiness", styles["SectionHeader"]))
    comp_data = [["Control Area", "Status", "Active Findings"]]
    for row in compute_owasp_compliance(scan):
        comp_data.append([Paragraph(html.escape(str(row["control"])), styles["FindingValue"]), str(row["status"]), str(row["open_findings"])])
    ct = Table(comp_data, colWidths=[290, 90, 90])
    ct.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), ink_dark),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d4d4d8")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]
        )
    )
    Story.append(ct)
    Story.append(Spacer(1, 14))

    # Vulnerability Summary Table (with Triage Status)
    Story.append(Paragraph("Vulnerability Summary", styles["SectionHeader"]))
    if scan.findings:
        data = [["Severity", "Title", "Triage", "Priority", "CVSS"]]
        for f in scan.findings:
            triage_label = getattr(f, "triage_status", "open").replace("_", " ").upper()
            data.append(
                [
                    html.escape(f.severity.upper()),
                    Paragraph(html.escape(f.title), styles["FindingValue"]),
                    html.escape(triage_label),
                    html.escape(f.remediation_priority or "-"),
                    str(f.cvss),
                ]
            )
        t = Table(data, colWidths=[58, 222, 75, 75, 40])
        t.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), ink_dark),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.whitesmoke),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d4d4d8")),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 6),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
                ]
            )
        )
        Story.append(t)
    else:
        Story.append(Paragraph("No vulnerabilities discovered.", styles["Normal"]))

    Story.append(PageBreak())

    # Detailed Technical Findings
    Story.append(Paragraph("Detailed Technical Findings", styles["SectionHeader"]))
    if not scan.findings:
        Story.append(Paragraph("No findings to detail.", styles["Normal"]))

    for idx, f in enumerate(scan.findings, 1):
        triage_label = getattr(f, "triage_status", "open").replace("_", " ").upper()
        Story.append(Paragraph(f"{idx}. {html.escape(f.title)}", styles["FindingTitle"]))
        meta_data = [
            [
                Paragraph("<b>Severity:</b>", styles["FindingLabel"]),
                Paragraph(html.escape(f.severity.upper()), styles["FindingValue"]),
                Paragraph("<b>CVSS v3.1:</b>", styles["FindingLabel"]),
                Paragraph(str(f.cvss), styles["FindingValue"]),
            ],
            [
                Paragraph("<b>Triage:</b>", styles["FindingLabel"]),
                Paragraph(html.escape(triage_label), styles["FindingValue"]),
                Paragraph("<b>Priority:</b>", styles["FindingLabel"]),
                Paragraph(html.escape(f.remediation_priority or "N/A"), styles["FindingValue"]),
            ],
            [
                Paragraph("<b>OWASP:</b>", styles["FindingLabel"]),
                Paragraph(html.escape(f.owasp or "N/A"), styles["FindingValue"]),
                Paragraph("<b>MITRE / CWE:</b>", styles["FindingLabel"]),
                Paragraph(html.escape(f"{f.mitre_attack or 'N/A'} | {f.cwe or 'N/A'}"), styles["FindingValue"]),
            ],
        ]
        mt = Table(meta_data, colWidths=[65, 165, 70, 170])
        mt.setStyle(
            TableStyle(
                [
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#d4d4d8")),
                    ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f4f4f5")),
                    ("BACKGROUND", (2, 0), (2, -1), colors.HexColor("#f4f4f5")),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        Story.append(mt)
        Story.append(Spacer(1, 8))
        Story.append(Paragraph("<b>Description:</b>", styles["FindingLabel"]))
        Story.append(Paragraph(html.escape(f.description), styles["FindingValue"]))
        Story.append(Spacer(1, 6))

        if f.evidence:
            Story.append(Paragraph("<b>Evidence:</b>", styles["FindingLabel"]))
            Story.append(Paragraph(html.escape(f.evidence).replace("\n", "<br/>"), styles["EvidenceBlock"]))
            Story.append(Spacer(1, 6))

        Story.append(Paragraph("<b>Recommendation:</b>", styles["FindingLabel"]))
        Story.append(Paragraph(html.escape(f.recommendation), styles["FindingValue"]))
        Story.append(Spacer(1, 14))

    doc.build(Story, onFirstPage=add_header_footer, onLaterPages=add_header_footer)
    pdf = buffer.getvalue()
    buffer.close()
    return pdf
