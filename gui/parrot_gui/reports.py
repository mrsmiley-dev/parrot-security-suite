"""PDF report generation."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from . import storage, system_info

FONT = "Helvetica"
if Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf").exists():
    pdfmetrics.registerFont(TTFont("DejaVuSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"))
    FONT = "DejaVuSans"


def default_report_dir() -> Path:
    return Path.home() / "ParrotReports"


def generate_pdf(path: str | Path, language: str = "en") -> str:
    target = Path(path).expanduser()
    target.parent.mkdir(parents=True, exist_ok=True)
    overview = system_info.collect()
    security = overview["security"]
    alerts = storage.list_alerts(include_acknowledged=True)[:50]
    scans = storage.list_scans(limit=20)
    styles = getSampleStyleSheet()
    body = ParagraphStyle("Body", parent=styles["Normal"], fontName=FONT, fontSize=9, leading=12)
    title = ParagraphStyle("Title", parent=styles["Title"], fontName=FONT, fontSize=18)
    heading = ParagraphStyle("Heading", parent=styles["Heading2"], fontName=FONT, fontSize=12)
    story: list[Any] = [
        Paragraph("Parrot Security Suite Report", title),
        Paragraph(f"Generated: {datetime.now(timezone.utc).isoformat()} • Host: {overview['hostname']} • OS: {overview['os']}", body),
        Spacer(1, 0.4 * cm),
        Paragraph(f"Risk score: {security['risk_score']} ({security['risk_label']})", heading),
        Paragraph(f"Open alerts: {security['unacknowledged_alerts']} • Critical: {security['alert_counts']['CRITICAL']} • High: {security['alert_counts']['HIGH']}", body),
        Spacer(1, 0.4 * cm),
        Paragraph("Recent alerts", heading),
    ]
    alert_rows = [["Time", "Source", "Severity", "Title"]]
    for alert in alerts[:20]:
        alert_rows.append([alert["timestamp"], alert["source"], alert["severity"], alert["title"]])
    if len(alert_rows) == 1:
        alert_rows.append(["—", "—", "—", "No alerts"])
    table = Table(alert_rows, colWidths=[4.2 * cm, 2.5 * cm, 2.2 * cm, 8 * cm])
    table.setStyle(TableStyle([("FONTNAME", (0, 0), (-1, -1), FONT), ("FONTSIZE", (0, 0), (-1, -1), 8), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#16233d")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey)]))
    story.extend([table, Spacer(1, 0.4 * cm), Paragraph("Recent scans", heading)])
    scan_rows = [["Time", "Tool", "Target"]]
    for scan in scans[:15]:
        scan_rows.append([scan["timestamp"], scan["tool"], scan["target"]])
    if len(scan_rows) == 1:
        scan_rows.append(["—", "—", "No scans"])
    table = Table(scan_rows, colWidths=[5 * cm, 3 * cm, 9 * cm])
    table.setStyle(TableStyle([("FONTNAME", (0, 0), (-1, -1), FONT), ("FONTSIZE", (0, 0), (-1, -1), 8), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#16233d")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), 0.25, colors.grey)]))
    story.append(table)
    SimpleDocTemplate(str(target), pagesize=A4, title="Parrot Security Report").build(story)
    return str(target)


def list_reports(directory: str | Path | None = None) -> list[Path]:
    folder = Path(directory).expanduser() if directory else default_report_dir()
    if not folder.is_dir():
        return []
    return sorted(folder.glob("*.pdf"), key=lambda item: item.stat().st_mtime, reverse=True)
