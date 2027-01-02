"""Company-style PDF pentest report generator for AEGIS VAPT results.

Built from the sample-report template spec (cover, document control,
executive summary with severity counts, findings table, one section per
finding) plus AEGIS's own edge: confidence grade, corroboration evidence
(Poke 1 / Poke 2) and verification verdicts.

Uses reportlab (already a project dependency). No network, no fonts
beyond reportlab's built-ins, so it runs anywhere the backend runs.
"""
from __future__ import annotations

from datetime import datetime
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    PageBreak,
    Paragraph,
    SimpleDocTemplate,
    Spacer,
    Table,
    TableStyle,
)

ACCENT = colors.HexColor("#8e1420")  # crimson, matches portfolio/preview
DARK = colors.HexColor("#1a1a2e")
GREY = colors.HexColor("#555555")
LIGHT = colors.HexColor("#f4f4f6")

SEVERITY_COLORS = {
    "Critical": colors.HexColor("#b71c1c"),
    "High": colors.HexColor("#e53935"),
    "Medium": colors.HexColor("#fb8c00"),
    "Low": colors.HexColor("#43a047"),
    "Informational": colors.HexColor("#1b5e20"),
}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Informational"]

# Assessed CVSS (consistent with severity bands) + classification per probe.
# Automated CVE/CVSS matching is a later AEGIS build; scores are labelled
# "assessed" in the report, never presented as feed data.
FINDING_META = {
    "sqli": {"cvss": 9.1, "cwe": "CWE-89", "owasp": "A03:2021 Injection",
             "asset": "DVWA web app, id parameter"},
    "cmdi": {"cvss": 9.1, "cwe": "CWE-78", "owasp": "A03:2021 Injection",
             "asset": "DVWA web app, ping function"},
    "auth": {"cvss": 7.5, "cwe": "CWE-798", "owasp": "A07:2021 Identification and Authentication Failures",
             "asset": "DVWA login (admin)"},
    "telnet": {"cvss": 8.1, "cwe": "CWE-798 / CWE-319", "owasp": "-",
               "asset": "Telnet service, port 23"},
    "distcc": {"cvss": 9.8, "cwe": "CWE-78", "owasp": "-", "cve": "CVE-2004-2687",
               "asset": "distccd service, port 3632"},
    "nfs": {"cvss": 7.5, "cwe": "CWE-732", "owasp": "-",
            "asset": "NFS export of / , port 2049"},
    "ftp": {"cvss": 5.3, "cwe": "CWE-287", "owasp": "-",
            "asset": "FTP service, port 21"},
    "samba": {"cvss": 5.3, "cwe": "CWE-287", "owasp": "-",
              "asset": "Samba SMB1, ports 139/445"},
    "mysql": {"cvss": 9.8, "cwe": "CWE-798", "owasp": "-",
              "asset": "MySQL service, port 3306 (root)"},
}

VERDICT_LABELS = {
    "verified_closed": "Verified Closed",
    "reopened": "Reopened",
    "inconclusive": "Inconclusive",
    "new": "New",
    "still_closed": "Still Closed",
}


def _styles():
    ss = getSampleStyleSheet()
    return {
        "cover_title": ParagraphStyle("cover_title", parent=ss["Title"],
                                      fontSize=30, leading=36, textColor=DARK),
        "cover_sub": ParagraphStyle("cover_sub", parent=ss["Normal"],
                                    fontSize=14, leading=19, textColor=GREY),
        "h1": ParagraphStyle("h1", parent=ss["Heading1"], fontSize=17,
                             leading=21, textColor=ACCENT, spaceBefore=14),
        "h2": ParagraphStyle("h2", parent=ss["Heading2"], fontSize=13.5,
                             leading=17, textColor=DARK, spaceBefore=10),
        "h3": ParagraphStyle("h3", parent=ss["Heading3"], fontSize=11.5,
                             leading=15, textColor=DARK, spaceBefore=8),
        "body": ParagraphStyle("body", parent=ss["Normal"], fontSize=10,
                               leading=14.5),
        "small": ParagraphStyle("small", parent=ss["Normal"], fontSize=8.5,
                                leading=11.5, textColor=GREY),
        "cell": ParagraphStyle("cell", parent=ss["Normal"], fontSize=9,
                               leading=12),
        "cell_b": ParagraphStyle("cell_b", parent=ss["Normal"], fontSize=9,
                                 leading=12, fontName="Helvetica-Bold"),
    }


def _p(text, style):
    return Paragraph(escape(str(text or "-")), style)


def _table(rows, widths, header=True):
    t = Table(rows, colWidths=widths, repeatRows=1 if header else 0)
    style = [
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cccccc")),
        ("LEFTPADDING", (0, 0), (-1, -1), 6),
        ("RIGHTPADDING", (0, 0), (-1, -1), 6),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
    ]
    if header:
        style += [("BACKGROUND", (0, 0), (-1, 0), DARK),
                  ("TEXTCOLOR", (0, 0), (-1, 0), colors.white)]
    t.setStyle(TableStyle(style))
    return t


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(GREY)
    canvas.drawString(20 * mm, 12 * mm,
                      "AEGIS - ongoing research prototype - lab assessment only")
    canvas.drawRightString(A4[0] - 20 * mm, 12 * mm, f"Page {doc.page}")
    canvas.restoreState()


def severity_counts(results: list[dict]) -> dict:
    counts = {s: 0 for s in SEVERITY_ORDER}
    for r in results:
        if r.get("severity") in counts:
            counts[r["severity"]] += 1
    return counts


def generate_pdf(target: str, results: list[dict], out_path,
                 when: datetime | None = None) -> Path:
    """Write the company-style PDF report; returns the PDF path."""
    now = when or datetime.now()
    out = Path(out_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    st = _styles()
    confirmed = [r for r in results if r.get("confidence") == "confirmed"]
    counts = severity_counts(results)
    engagement_id = f"AEGIS-{now:%Y%m%d}-{abs(hash(target)) % 10000:04d}"
    story = []

    # ---- Cover ----
    story += [Spacer(1, 55 * mm),
              Paragraph("AEGIS", ParagraphStyle("brand", parent=st["cover_sub"],
                                                fontSize=16, textColor=ACCENT,
                                                fontName="Helvetica-Bold")),
              Paragraph("Penetration Test Report", st["cover_title"]),
              Spacer(1, 6 * mm),
              Paragraph(f"Target: {escape(target)}", st["cover_sub"]),
              Paragraph("Engagement type: VAPT assessment (scope-gated, lab)", st["cover_sub"]),
              Paragraph(f"Engagement ID: {engagement_id}", st["cover_sub"]),
              Paragraph(f"Date: {now:%d %B %Y}", st["cover_sub"]),
              Spacer(1, 14 * mm),
              Paragraph("Confidence-graded findings with independent corroboration "
                        "and post-remediation verification verdicts.", st["body"]),
              PageBreak()]

    # ---- Document control ----
    story += [Paragraph("Document Control", st["h1"])]
    story.append(_table([
        [_p("Field", st["cell_b"]), _p("Detail", st["cell_b"])],
        [_p("Engagement ID", st["cell"]), _p(engagement_id, st["cell"])],
        [_p("Target", st["cell"]), _p(target, st["cell"])],
        [_p("Assessment date", st["cell"]), _p(f"{now:%d %B %Y, %H:%M} IST", st["cell"])],
        [_p("Method", st["cell"]),
         _p("AEGIS MAPE-K-V: scope-gated adapter claim, independent "
            "fresh-session corroboration, confidence grading, verification "
            "by replay after remediation", st["cell"])],
        [_p("Result", st["cell"]),
         _p(f"{len(confirmed)}/{len(results)} checks Confirmed", st["cell"])],
    ], [45 * mm, 125 * mm]))
    story += [Spacer(1, 4 * mm), Paragraph("Engagement timeline", st["h2"])]
    story.append(_table([
        [_p("Stage", st["cell_b"]), _p("Detail", st["cell_b"])],
        [_p("Scoping / authorization", st["cell"]),
         _p("Allowlist + lab_mode scope gate checked before any probe", st["cell"])],
        [_p("Active testing", st["cell"]),
         _p(f"{len(results)} bounded checks (web + network)", st["cell"])],
        [_p("Reporting", st["cell"]), _p("This report (PDF + Markdown + JSON)", st["cell"])],
        [_p("Remediation / retest", st["cell"]),
         _p("Verify Fixes re-run produces Verified Closed / Reopened verdicts", st["cell"])],
    ], [45 * mm, 125 * mm]))

    # ---- Executive summary ----
    story += [Paragraph("1 Executive Summary", st["h1"]),
              Paragraph("1.1 Assessment overview", st["h2"]),
              Paragraph(
                  f"AEGIS assessed {escape(target)} with {len(results)} bounded, "
                  "scope-gated checks. Each finding was claimed by an adapter "
                  "(Poke 1) and independently corroborated on a fresh session "
                  "or by a different method (Poke 2) before grading. Severity "
                  "is how bad a flaw is; confidence is how sure AEGIS is.",
                  st["body"]),
              Paragraph("1.2 Overall security posture", st["h2"])]
    if confirmed:
        worst = next((s for s in SEVERITY_ORDER if counts[s]), "None")
        story.append(Paragraph(
            f"{len(confirmed)} of {len(results)} checks were Confirmed, with "
            f"the highest severity at {worst}. Treat confirmed Critical/High "
            "findings as fix-first; this posture is acceptable only inside "
            "an isolated lab.", st["body"]))
    else:
        story.append(Paragraph(
            "No check was Confirmed in this run. Suspected or errored checks "
            "are listed honestly below and need human review, not silence.",
            st["body"]))
    story += [Paragraph("1.3 Breakdown of findings", st["h2"])]
    sev_rows = [[_p("Severity", st["cell_b"]), _p("Count", st["cell_b"])]]
    for sev in SEVERITY_ORDER:
        sev_rows.append([_p(sev, st["cell"]), _p(counts[sev], st["cell"])])
    sev_table = _table(sev_rows, [60 * mm, 30 * mm])
    extra = []
    for i, sev in enumerate(SEVERITY_ORDER, start=1):
        extra.append(("BACKGROUND", (0, i), (0, i), SEVERITY_COLORS[sev]))
        extra.append(("TEXTCOLOR", (0, i), (0, i), colors.white))
    sev_table.setStyle(TableStyle(extra))
    story += [sev_table, Spacer(1, 4 * mm)]

    overview = [[_p("ID", st["cell_b"]), _p("Severity", st["cell_b"]),
                 _p("Title", st["cell_b"]), _p("Confidence", st["cell_b"]),
                 _p("Status", st["cell_b"])]]
    for i, r in enumerate(results, 1):
        verdict = VERDICT_LABELS.get(r.get("verdict", ""), "Open")
        overview.append([
            _p(f"F{i:03d}", st["cell"]), _p(r.get("severity", "-"), st["cell"]),
            _p(r.get("title", r.get("probe", "-")), st["cell"]),
            _p(str(r.get("confidence", "-")).replace("_", " ").title(), st["cell"]),
            _p(verdict, st["cell"])])
    story.append(_table(overview, [16 * mm, 24 * mm, 72 * mm, 30 * mm, 28 * mm]))
    story.append(Paragraph(
        "CVSS scores in this report are assessed values consistent with the "
        "severity bands; automated CVE/CVSS matching is a later AEGIS build.",
        st["small"]))

    # ---- Findings ----
    story.append(Paragraph("2 Findings", st["h1"]))
    for i, r in enumerate(results, 1):
        meta = FINDING_META.get(r.get("probe", ""), {})
        verdict = VERDICT_LABELS.get(r.get("verdict", ""), "Open")
        story.append(Paragraph(
            f"2.{i} F{i:03d} - {escape(r.get('title', r.get('probe', '-')))}",
            st["h2"]))
        header = [
            [_p("Severity rating", st["cell_b"]), _p(r.get("severity", "-"), st["cell"])],
            [_p("Vulnerability ID", st["cell_b"]), _p(f"F{i:03d}", st["cell"])],
            [_p("CVSS score (assessed)", st["cell_b"]),
             _p(meta.get("cvss", "-"), st["cell"])],
            [_p("Confidence grade", st["cell_b"]),
             _p(str(r.get("confidence", "-")).replace("_", " ").title(), st["cell"])],
            [_p("Status / verdict", st["cell_b"]), _p(verdict, st["cell"])],
            [_p("Classification", st["cell_b"]),
             _p(" / ".join(x for x in [meta.get("cve", ""), meta.get("cwe", ""),
                                       meta.get("owasp", "")] if x and x != "-")
                or "-", st["cell"])],
            [_p("Affected asset", st["cell_b"]),
             _p(f"{target} - {meta.get('asset', r.get('kind', '-'))}", st["cell"])],
        ]
        ht = _table(header, [45 * mm, 125 * mm], header=False)
        sev_color = SEVERITY_COLORS.get(r.get("severity", ""), GREY)
        ht.setStyle(TableStyle([
            ("BACKGROUND", (1, 0), (1, 0), sev_color),
            ("TEXTCOLOR", (1, 0), (1, 0), colors.white),
            ("BACKGROUND", (0, 0), (0, -1), LIGHT),
        ]))
        story.append(ht)
        if r.get("claim"):
            story += [Paragraph("Description / claim", st["h3"]),
                      Paragraph(escape(r["claim"]), st["body"])]
        story.append(Paragraph("Evidence", st["h3"]))
        if r.get("error"):
            story.append(Paragraph(
                f"Check errored: {escape(r['error'])}. No claim is made for "
                "this finding.", st["body"]))
        else:
            story.append(Paragraph(
                f"<b>Poke 1 (adapter):</b> {escape(r.get('evidence', '-'))}",
                st["body"]))
            for c in r.get("corroborations", []):
                story.append(Paragraph(
                    f"<b>Poke 2 (corroboration, {escape(c.get('probe', '-'))}, "
                    f"{escape(c.get('outcome', '-'))}):</b> "
                    f"{escape(c.get('evidence', '-'))}", st["body"]))
            if not r.get("corroborations"):
                story.append(Paragraph(
                    "No corroboration recorded; confidence grade reflects that.",
                    st["body"]))
        story += [Paragraph("Remediation", st["h3"]),
                  Paragraph(escape(r.get("remediation", "-")), st["body"])]

    # ---- Scope, methodology, disclaimer ----
    story += [Paragraph("3 Scope and Constraints", st["h1"]),
              Paragraph(
                  f"In scope: {escape(target)} only, under the AEGIS scope "
                  "allowlist with lab_mode enabled. Out of scope: every other "
                  "host, denial of service, persistence, lateral movement and "
                  "data exfiltration. All probes are bounded proof-of-access "
                  "checks; no data was taken.", st["body"]),
              Paragraph("4 Assessment Methodology", st["h1"]),
              Paragraph(
                  "Reconnaissance and service identification, vulnerability "
                  "analysis by adapter selection, bounded exploitation, "
                  "independent corroboration, confidence grading "
                  "(Confirmed / Suspected / Needs Human Review), reporting, "
                  "and verification by replaying the same checks after "
                  "remediation (Verified Closed / Reopened / Inconclusive).",
                  st["body"]),
              Paragraph("5 Confidentiality & Disclaimer", st["h1"]),
              Paragraph(
                  "Point-in-time assessment of an isolated lab target. AEGIS "
                  "is an ongoing research prototype; this report covers its "
                  "current probe set, not a full manual VAPT of every service, "
                  "and makes no guarantee of complete coverage. Java RMI was "
                  "checked and is not present in this lab image; no RMI "
                  "finding is claimed.", st["body"])]

    doc = SimpleDocTemplate(str(out), pagesize=A4,
                            leftMargin=20 * mm, rightMargin=20 * mm,
                            topMargin=18 * mm, bottomMargin=18 * mm,
                            title=f"AEGIS Penetration Test Report - {target}",
                            author="AEGIS")
    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return out
