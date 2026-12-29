"""Downloadable PDF scan report generator using ReportLab.

Generates clean, dark-accented executive/technical PDF reports saved strictly
inside the configured `reports/` directory (outside static/).
"""

from __future__ import annotations

import logging
import re
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape

from scanner.hasher import format_file_size
from scanner.validators import is_path_within_directory

logger = logging.getLogger(__name__)

try:
    from reportlab.lib import colors  # type: ignore[import-not-found]
    from reportlab.lib.pagesizes import letter  # type: ignore[import-not-found]
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet  # type: ignore[import-not-found]
    from reportlab.lib.units import inch  # type: ignore[import-not-found]
    from reportlab.platypus import (  # type: ignore[import-not-found]
        Paragraph,
        SimpleDocTemplate,
        Spacer,
        Table,
        TableStyle,
    )

    REPORTLAB_AVAILABLE = True
except ImportError:
    REPORTLAB_AVAILABLE = False

SAFE_ID_RE = re.compile(r"^[a-fA-F0-9]{12,48}$")


def _safe_text(value: Any) -> str:
    """Escape text for ReportLab Paragraph XML markup."""
    return escape(str(value if value is not None else "N/A"))


def _verdict_hex(verdict: str) -> str:
    return {
        "CLEAN": "#10b981",
        "SUSPICIOUS": "#f59e0b",
        "MALICIOUS": "#ef4444",
        "SCAN ERROR": "#64748b",
    }.get(verdict.upper(), "#64748b")


def generate_pdf_report(scan: dict[str, Any], reports_dir: Path) -> Path:
    """Generate (or regenerate) a PDF report for the given scan record."""
    if not REPORTLAB_AVAILABLE:
        raise RuntimeError(
            "ReportLab is not installed. Run `pip install reportlab` to enable PDF report generation."
        )

    scan_id = str(scan.get("id", ""))
    if not SAFE_ID_RE.match(scan_id):
        raise ValueError("Invalid scan ID format for PDF report.")

    out_dir = Path(reports_dir).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    pdf_filename = f"fileshield_report_{scan_id}.pdf"
    pdf_path = (out_dir / pdf_filename).resolve()
    if not is_path_within_directory(pdf_path, out_dir):
        raise ValueError("Refusing to write PDF report outside reports directory.")

    styles = getSampleStyleSheet()
    navy = colors.HexColor("#0f172a")
    slate_bg = colors.HexColor("#f1f5f9")
    border_color = colors.HexColor("#cbd5e1")
    accent = colors.HexColor("#38bdf8")
    verdict_color = colors.HexColor(_verdict_hex(str(scan.get("verdict", "SCAN ERROR"))))

    title_style = ParagraphStyle(
        "FSTitle",
        parent=styles["Heading1"],
        fontSize=20,
        leading=24,
        textColor=colors.white,
        spaceAfter=2,
    )
    subtitle_style = ParagraphStyle(
        "FSSubtitle",
        parent=styles["Normal"],
        fontSize=9,
        textColor=colors.HexColor("#cbd5e1"),
    )
    h2_style = ParagraphStyle(
        "FSH2",
        parent=styles["Heading2"],
        fontSize=12,
        leading=15,
        textColor=navy,
        spaceBefore=12,
        spaceAfter=6,
    )
    body_style = ParagraphStyle(
        "FSBody",
        parent=styles["Normal"],
        fontSize=9,
        leading=12.5,
        textColor=colors.HexColor("#1e293b"),
    )
    mono_style = ParagraphStyle(
        "FSMono",
        parent=styles["Normal"],
        fontName="Courier",
        fontSize=7.5,
        leading=10,
        textColor=colors.HexColor("#0f172a"),
    )
    note_style = ParagraphStyle(
        "FSNote",
        parent=styles["Normal"],
        fontSize=8,
        leading=11,
        textColor=colors.HexColor("#475569"),
    )

    doc = SimpleDocTemplate(
        str(pdf_path),
        pagesize=letter,
        leftMargin=0.6 * inch,
        rightMargin=0.6 * inch,
        topMargin=0.55 * inch,
        bottomMargin=0.55 * inch,
        title=f"FileShield Scan Report - {scan.get('sanitized_filename', scan_id)}",
        author="FileShield Local Malware Detection",
    )

    story: list[Any] = []
    usable_width = letter[0] - 1.2 * inch

    # Header banner
    banner_data = [
        [
            Paragraph("<b>FileShield</b> — Malware Detection Report", title_style),
            Paragraph(
                f"<b>{_safe_text(scan.get('verdict', 'SCAN ERROR'))}</b><br/>"
                f"Risk Score: {int(scan.get('risk_score', 0))}/100 ({_safe_text(scan.get('risk_level', 'N/A'))})",
                ParagraphStyle(
                    "FSBadge",
                    parent=styles["Normal"],
                    fontSize=10,
                    leading=13,
                    textColor=colors.white,
                    alignment=2,
                ),
            ),
        ],
        [
            Paragraph(
                f"Scan ID: {_safe_text(scan_id)}  |  Timestamp (UTC): {_safe_text(scan.get('created_at'))}",
                subtitle_style,
            ),
            Paragraph(
                "Local-Only Static Analysis",
                ParagraphStyle(
                    "FSSubRight",
                    parent=subtitle_style,
                    alignment=2,
                ),
            ),
        ],
    ]
    banner = Table(banner_data, colWidths=[usable_width * 0.68, usable_width * 0.32])
    banner.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), navy),
                ("BACKGROUND", (1, 0), (1, 0), verdict_color),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("LEFTPADDING", (0, 0), (-1, -1), 12),
                ("RIGHTPADDING", (0, 0), (-1, -1), 12),
                ("TOPPADDING", (0, 0), (-1, -1), 9),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 9),
                ("LINEBELOW", (0, 1), (-1, 1), 2, accent),
            ]
        )
    )
    story.append(banner)
    story.append(Spacer(1, 10))

    # Executive summary
    story.append(Paragraph("Executive Summary", h2_style))
    summary_table = Table(
        [[Paragraph(_safe_text(scan.get("summary", "")), body_style)]],
        colWidths=[usable_width],
    )
    summary_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, -1), slate_bg),
                ("BOX", (0, 0), (-1, -1), 0.75, border_color),
                ("LINEBEFORE", (0, 0), (0, -1), 3, verdict_color),
                ("LEFTPADDING", (0, 0), (-1, -1), 10),
                ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                ("TOPPADDING", (0, 0), (-1, -1), 8),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ]
        )
    )
    story.append(summary_table)

    # File metadata table
    story.append(Paragraph("File Identification &amp; Metadata", h2_style))
    meta_rows = [
        ["Sanitized Filename", Paragraph(_safe_text(scan.get("sanitized_filename")), body_style)],
        ["Extension / File Size", f".{_safe_text(scan.get('extension'))}  |  {format_file_size(int(scan.get('file_size', 0)))} ({int(scan.get('file_size', 0)):,} bytes)"],
        ["Detected Signature", Paragraph(_safe_text(scan.get("magic_label")), body_style)],
        ["Claimed / Guessed MIME", Paragraph(f"{_safe_text(scan.get('claimed_mime'))}  /  {_safe_text(scan.get('guessed_mime'))}", body_style)],
        ["Shannon Entropy", f"{float(scan.get('entropy', 0.0)):.3f} bits/byte (scale 0–8)"],
        ["Primary Engine(s)", Paragraph(_safe_text(scan.get("primary_engine")), body_style)],
        ["Matched Rules / Sigs", Paragraph(_safe_text(scan.get("matched_rules_summary")), body_style)],
        ["Scan Duration", f"{int(scan.get('scan_duration_ms', 0))} ms"],
        ["SHA-256", Paragraph(_safe_text(scan.get("sha256")), mono_style)],
        ["SHA-1 (legacy info)", Paragraph(_safe_text(scan.get("sha1")), mono_style)],
        ["MD5 (legacy info)", Paragraph(_safe_text(scan.get("md5")), mono_style)],
    ]
    meta_table = Table(meta_rows, colWidths=[usable_width * 0.28, usable_width * 0.72])
    meta_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#e2e8f0")),
                ("GRID", (0, 0), (-1, -1), 0.5, border_color),
                ("FONTNAME", (0, 0), (0, -1), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("TEXTCOLOR", (0, 0), (-1, -1), navy),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(meta_table)

    details = scan.get("details") or {}
    classification = details.get("classification") or {}
    engines = details.get("engines") or {}

    # Explainable Risk Score Breakdown
    story.append(Paragraph("Explainable Risk Score Breakdown", h2_style))
    risk_factors = classification.get("risk_factors") or []
    if risk_factors:
        rf_rows = [["Source", "Indicator", "Pts", "Explanation"]]
        for rf in risk_factors:
            rf_rows.append(
                [
                    Paragraph(_safe_text(rf.get("source")), body_style),
                    Paragraph(f"<b>{_safe_text(rf.get('label'))}</b>", body_style),
                    f"+{int(rf.get('points', 0))}",
                    Paragraph(_safe_text(rf.get("explanation")), note_style),
                ]
            )
        rf_table = Table(
            rf_rows,
            colWidths=[usable_width * 0.19, usable_width * 0.30, usable_width * 0.08, usable_width * 0.43],
        )
        rf_table.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), navy),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                    ("FONTSIZE", (0, 0), (-1, 0), 8.5),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, slate_bg]),
                    ("GRID", (0, 0), (-1, -1), 0.5, border_color),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ALIGN", (2, 1), (2, -1), "CENTER"),
                    ("LEFTPADDING", (0, 0), (-1, -1), 6),
                    ("RIGHTPADDING", (0, 0), (-1, -1), 6),
                    ("TOPPADDING", (0, 0), (-1, -1), 5),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
                ]
            )
        )
        story.append(rf_table)
    else:
        story.append(
            Paragraph("No risk indicators contributed points to this scan.", body_style)
        )

    # Engine Results Summary
    story.append(Paragraph("Detection Engine Results", h2_style))
    clam = engines.get("clamav") or {}
    yara_info = engines.get("yara") or {}
    vt_info = engines.get("virustotal") or {}

    eng_rows = [
        ["Engine", "Status", "Details"],
        [
            "ClamAV CLI",
            _safe_text(str(clam.get("status", "unknown")).upper()),
            Paragraph(
                _safe_text(
                    clam.get("message", "")
                    + (f" Signatures: {', '.join(clam.get('signatures', []))}" if clam.get("signatures") else "")
                ),
                body_style,
            ),
        ],
        [
            "YARA Rules",
            _safe_text(str(yara_info.get("status", "unknown")).upper()),
            Paragraph(
                _safe_text(
                    yara_info.get("message", "")
                    + (
                        f" Matched: {', '.join(m.get('rule', '') for m in yara_info.get('matches', []))}"
                        if yara_info.get("matches")
                        else ""
                    )
                ),
                body_style,
            ),
        ],
        [
            "VirusTotal (Hash Only)",
            _safe_text(str(vt_info.get("status", "skipped")).upper()),
            Paragraph(_safe_text(vt_info.get("message", "")), body_style),
        ],
    ]
    eng_table = Table(
        eng_rows,
        colWidths=[usable_width * 0.24, usable_width * 0.17, usable_width * 0.59],
    )
    eng_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), navy),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, slate_bg]),
                ("GRID", (0, 0), (-1, -1), 0.5, border_color),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("LEFTPADDING", (0, 0), (-1, -1), 7),
                ("RIGHTPADDING", (0, 0), (-1, -1), 7),
                ("TOPPADDING", (0, 0), (-1, -1), 5),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
            ]
        )
    )
    story.append(eng_table)

    # Disclaimers footer
    story.append(Spacer(1, 14))
    disclaimer_text = classification.get(
        "disclaimer",
        "No signature detection does not guarantee a file is completely safe. "
        "Heuristic matches are not definitive proof of malware.",
    )
    story.append(
        Paragraph(
            f"<b>Important Security Notice &amp; Limitations:</b> {_safe_text(disclaimer_text)} "
            "Uploaded files were never executed, rendered, or extracted, and temporary copies "
            "are deleted after scanning. Privacy: VirusTotal never receives uploaded files; "
            "hash lookups occur only when explicitly enabled.",
            note_style,
        )
    )

    doc.build(story)
    return pdf_path
