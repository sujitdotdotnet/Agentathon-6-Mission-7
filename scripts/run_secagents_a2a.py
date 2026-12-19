"""
GitHub Actions runner for SecAgents A2A v1.0 security assessments.

Pure A2A flow (no ``mcp`` package required):
  1. Collects repository source/IaC files (or passes public repo URL / demo mode)
  2. Discovers ``/.well-known/agent-card.json`` and sends ``SendMessage`` to ``/a2a``
     (with Render cold-start retries and optional ``GetTask`` polling)
  3. Saves all 6 report formats locally in ``reports/``:
       - ``secagents-report.md``   (executive header + full A2A Markdown report)
       - ``secagents-report.json`` (full A2A result bundle)
       - ``secagents-report.pptx`` (5-slide executive deck via ``python-pptx``)
       - ``secagents-report.docx`` (structured report via ``python-docx``)
       - ``secagents-report.xlsx`` (multi-sheet workbook via ``openpyxl``)
       - ``secagents-report.pdf``  (formatted PDF via ``reportlab``)
     plus ``secagents-summary.json`` for the post-approval Jira & Slack step.
  4. Exports normalized metrics to ``$GITHUB_OUTPUT``.
"""

from __future__ import annotations

import json
import os
import sys
import tomllib
from pathlib import Path
from typing import Any
from xml.sax.saxutils import escape as xml_escape

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

from secagents_a2a import (  # noqa: E402
    DEFAULT_A2A_BASE_URL,
    SecAgentsA2AError,
    resolve_base_url,
    send_a2a_assessment,
)

REPORTS_DIR = Path("reports")

EXCLUDED_DIRS = {
    ".git",
    ".venv",
    "venv",
    "__pycache__",
    "results",
    "reports",
    "node_modules",
    ".mypy_cache",
    ".pytest_cache",
}
EXCLUDED_FILES = {
    "uv.lock",
    "package-lock.json",
    "poetry.lock",
    "pnpm-lock.yaml",
    "secagents-report.md",
    "secagents-report.json",
    "secagents-summary.json",
}
CODE_EXTENSIONS = {
    ".py",
    ".tf",
    ".tfvars",
    ".hcl",
    ".js",
    ".ts",
    ".tsx",
    ".jsx",
    ".yaml",
    ".yml",
    ".toml",
    ".json",
    ".sh",
    ".sql",
}
MAX_FILE_BYTES = 120_000
MAX_CODE_BYTES = 1_800_000
MAX_CODE_FILES = 250


def _is_excluded_path(path: Path) -> bool:
    for part in path.parts:
        if part in EXCLUDED_DIRS:
            return True
    name = path.name
    if name == ".env" or name.startswith(".env.") or name in EXCLUDED_FILES:
        return True
    if name.endswith((".pem", ".key", ".p12", ".pfx", ".pyc", ".pdf", ".docx", ".xlsx", ".pptx", ".zip")):
        return True
    return False


def extract_requirements_text(root: Path = Path(".")) -> str:
    """Return requirements.txt contents, or pinned package==version lines parsed from uv.lock."""
    req_file = root / "requirements.txt"
    if req_file.is_file() and not _is_excluded_path(req_file):
        return req_file.read_text(encoding="utf-8", errors="ignore")[:MAX_CODE_BYTES].strip()

    uv_lock = root / "uv.lock"
    if not uv_lock.is_file():
        return ""
    try:
        data = tomllib.loads(uv_lock.read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"[warn] Could not parse uv.lock: {exc}", file=sys.stderr)
        return ""

    pinned: list[str] = []
    seen: set[str] = set()
    for pkg in data.get("package", []):
        if not isinstance(pkg, dict):
            continue
        name = str(pkg.get("name", "")).strip()
        version = str(pkg.get("version", "")).strip()
        source = pkg.get("source", {}) or {}
        if isinstance(source, dict) and ("virtual" in source or "editable" in source):
            continue
        if not name or not version:
            continue
        line = f"{name}=={version}"
        key = line.lower()
        if key not in seen:
            seen.add(key)
            pinned.append(line)
    return "\n".join(sorted(pinned))[:MAX_CODE_BYTES]


def collect_workspace_code_bundle(root: Path = Path(".")) -> str:
    """Bundle safe repository source & IaC files using SecAgents' ``### FILE: path`` delimiter."""
    chunks: list[str] = []
    total_bytes = 0
    count = 0

    for path in sorted(root.rglob("*")):
        if count >= MAX_CODE_FILES:
            break
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if _is_excluded_path(rel):
            continue
        if rel.name in {"requirements.txt", "Dockerfile"}:
            continue
        if rel.suffix.lower() not in CODE_EXTENSIONS:
            continue
        size = path.stat().st_size
        if size == 0 or size > MAX_FILE_BYTES or total_bytes + size > MAX_CODE_BYTES:
            continue
        body = path.read_text(encoding="utf-8", errors="ignore")
        if "\x00" in body:
            continue
        chunk = f"### FILE: {rel.as_posix()}\n" + body.rstrip("\n") + "\n"
        chunk_bytes = len(chunk.encode("utf-8", errors="replace"))
        if total_bytes + chunk_bytes > MAX_CODE_BYTES:
            break
        chunks.append(chunk)
        total_bytes += chunk_bytes
        count += 1

    return "\n".join(chunks)


def collect_config_yaml(root: Path = Path(".")) -> str:
    """Combine non-secret YAML configuration files from the repository."""
    parts: list[str] = []
    total_bytes = 0
    for path in sorted(root.rglob("*")):
        if not path.is_file():
            continue
        rel = path.relative_to(root)
        if _is_excluded_path(rel):
            continue
        if rel.suffix.lower() not in {".yaml", ".yml"}:
            continue
        size = path.stat().st_size
        if size == 0 or size > MAX_FILE_BYTES or total_bytes + size > 250_000:
            continue
        body = path.read_text(encoding="utf-8", errors="ignore")
        parts.append(f"# --- {rel.as_posix()} ---\n{body}")
        total_bytes += len(body.encode("utf-8", errors="replace"))
    return "\n\n".join(parts)


def _stringify(val: Any) -> str:
    if isinstance(val, str):
        return val
    return json.dumps(val, indent=2, default=str)


def _extract_section_preview(structured_data: Any, keys: tuple[str, ...]) -> str:
    if isinstance(structured_data, dict):
        for k in keys:
            if k in structured_data and structured_data[k]:
                return _stringify(structured_data[k]).replace("\n", " ")[:320]
    elif isinstance(structured_data, list):
        for item in structured_data:
            if isinstance(item, dict):
                preview = _extract_section_preview(item, keys)
                if preview:
                    return preview
    return ""


def render_markdown_report(
    repo_url: str,
    result: dict[str, Any],
) -> str:
    summary = result.get("summary", {})
    agent = result.get("agent", {})
    agent_label = f"{agent.get('name', 'SecAgents')} {agent.get('version', '')}".strip()
    gate_badge = (
        "HUMAN APPROVAL REQUIRED (CRITICAL/HIGH detected)"
        if summary.get("has_blocking_findings")
        else "PASS (No CRITICAL/HIGH findings)"
    )
    report_files = ", ".join(f"`secagents-report.{ext}`" for ext in summary.get("generated_files", [])) or "none"
    native_md = str(result.get("markdown") or "").strip()

    parts = [
        "# SecAgents A2A Security Assessment Report",
        "",
        "| Metric | Value |",
        "| --- | --- |",
        f"| Repository | {repo_url or 'n/a'} |",
        f"| Protocol | `{result.get('protocol', 'a2a-1.0')}` |",
        f"| Agent | `{agent_label}` |",
        f"| Task ID | `{result.get('task_id') or 'n/a'}` |",
        f"| Task State | `{result.get('state', 'TASK_STATE_COMPLETED')}` |",
        f"| Overall Risk | `{summary.get('overall_risk', 'UNKNOWN')}` |",
        (
            f"| CRITICAL / HIGH / MEDIUM / LOW | "
            f"`{summary.get('critical_count', 0)}` / `{summary.get('high_count', 0)}` / "
            f"`{summary.get('medium_count', 0)}` / `{summary.get('low_count', 0)}` |"
        ),
        f"| OWASP AI Score | `{summary.get('owasp_score') if summary.get('owasp_score') is not None else 'n/a'}` |",
        f"| CISA KEV Hits | `{', '.join(summary.get('kev_hits', [])) or 'None'}` |",
        f"| Gate Status | {gate_badge} |",
        f"| Generated Artifacts | {report_files} |",
        "",
    ]

    if native_md:
        parts.extend(["## Full Report (SecAgents A2A)", "", native_md, ""])
    elif result.get("structured_data") is not None:
        parts.extend(
            [
                "## Structured Assessment Data",
                "",
                "```json",
                _stringify(result["structured_data"]),
                "```",
                "",
            ]
        )

    top_findings = summary.get("top_findings", [])
    if top_findings and not native_md:
        parts.append("## Top Findings")
        parts.append("")
        for f in top_findings[:15]:
            fid = f"{f['id']} — " if f.get("id") else ""
            parts.append(f"- **[{f.get('severity', 'INFO')}]** {fid}{f.get('title', '')}")
        parts.append("")

    gaps = summary.get("compliance_gaps", [])
    if gaps and not native_md:
        parts.extend(["## Compliance Gaps", *[f"- {g}" for g in gaps], ""])

    actions = summary.get("containment_actions", [])
    if actions and not native_md:
        parts.extend(["## Proposed Containment Actions (Manual Review)", *[f"- {a}" for a in actions], ""])

    return "\n".join(parts).strip() + "\n"


def _add_slide_bullets(slide: Any, title: str, bullets: list[str], subtitle: str = "") -> None:
    from pptx.util import Inches, Pt

    title_shape = slide.shapes.title
    if title_shape is not None:
        title_shape.text = title
        for p in title_shape.text_frame.paragraphs:
            for run in p.runs:
                run.font.size = Pt(28)
                run.font.bold = True

    top_in = 1.45
    if subtitle:
        sub_box = slide.shapes.add_textbox(Inches(0.7), Inches(1.2), Inches(11.8), Inches(0.5))
        sub_tf = sub_box.text_frame
        sub_tf.word_wrap = True
        sub_p = sub_tf.paragraphs[0]
        sub_p.text = subtitle
        sub_p.font.size = Pt(14)
        top_in = 1.8

    body_box = slide.shapes.add_textbox(Inches(0.7), Inches(top_in), Inches(11.8), Inches(5.0))
    tf = body_box.text_frame
    tf.word_wrap = True
    items = bullets or ["No items reported for this section."]
    for idx, line in enumerate(items[:12]):
        p = tf.paragraphs[0] if idx == 0 else tf.add_paragraph()
        p.text = f"• {line[:220]}"
        p.font.size = Pt(15)
        p.space_after = Pt(8)


def build_pptx_report(summary: dict[str, Any], result: dict[str, Any], out_path: Path) -> Path | None:
    """Build a 5-slide executive PPTX presentation from the A2A assessment."""
    try:
        from pptx import Presentation
        from pptx.dml.color import RGBColor
        from pptx.util import Inches, Pt
    except ImportError:
        print("[warn] python-pptx is not installed; skipping PPTX generation.", file=sys.stderr)
        return None

    prs = Presentation()
    prs.slide_width = Inches(13.333)
    prs.slide_height = Inches(7.5)
    blank = prs.slide_layouts[5]

    risk = str(summary.get("overall_risk", "UNKNOWN")).upper()
    risk_color = {
        "CRITICAL": RGBColor(192, 0, 0),
        "HIGH": RGBColor(217, 95, 2),
        "MEDIUM": RGBColor(191, 144, 0),
        "LOW": RGBColor(34, 139, 34),
    }.get(risk, RGBColor(80, 90, 110))

    # Slide 1: Cover
    s1 = prs.slides.add_slide(prs.slide_layouts[0])
    s1.shapes.title.text = "SecAgents A2A Security Assessment"
    s1.placeholders[1].text = (
        f"Repository: {summary.get('repository', 'n/a')}\n"
        f"Protocol: {result.get('protocol', 'a2a-1.0')}  |  Task: {result.get('task_id') or 'n/a'}\n"
        f"Overall Risk: {risk}\n"
        f"Critical: {summary.get('critical_count', 0)}  |  High: {summary.get('high_count', 0)}  "
        f"|  Medium: {summary.get('medium_count', 0)}  |  Low: {summary.get('low_count', 0)}\n"
        f"Commit: {str(summary.get('commit_sha', ''))[:12]}"
    )
    badge = s1.shapes.add_textbox(Inches(4.7), Inches(5.8), Inches(4.0), Inches(0.8))
    badge.fill.solid()
    badge.fill.fore_color.rgb = risk_color
    bp = badge.text_frame.paragraphs[0]
    bp.text = f"RISK RATING: {risk}"
    bp.font.size = Pt(18)
    bp.font.bold = True
    bp.font.color.rgb = RGBColor(255, 255, 255)

    # Slide 2: Executive Summary
    exec_bullets = [
        f"Overall Risk Rating: {risk}",
        f"Protocol / Agent: {result.get('protocol', 'a2a-1.0')} — {result.get('agent', {}).get('name', 'SecAgents')} {result.get('agent', {}).get('version', '')}".strip(),
        f"Total Findings: {summary.get('total_findings', 0)} "
        f"(Critical: {summary.get('critical_count', 0)}, High: {summary.get('high_count', 0)}, "
        f"Medium: {summary.get('medium_count', 0)}, Low: {summary.get('low_count', 0)})",
        f"OWASP AI Posture Score: {summary.get('owasp_score') if summary.get('owasp_score') is not None else 'n/a'}",
        f"Discovered CVEs: {', '.join(summary.get('cves', [])[:8]) or 'None'}",
        f"CISA KEV (Actively Exploited): {', '.join(summary.get('kev_hits', [])) or 'None detected'}",
        f"Generated Reports: {', '.join(f.upper() for f in summary.get('generated_files', [])) or 'MD, JSON, DOCX, XLSX, PDF, PPTX'}",
    ]
    _add_slide_bullets(prs.slides.add_slide(blank), "Executive Summary", exec_bullets)

    # Slide 3: Top Findings
    finding_bullets = [
        f"[{f.get('severity', 'INFO')}] {(f.get('id', '') + ' — ') if f.get('id') else ''}{f.get('title', '')}"
        for f in summary.get("top_findings", [])[:10]
    ]
    _add_slide_bullets(prs.slides.add_slide(blank), "Top Security Findings", finding_bullets)

    # Slide 4: Correlation, Critic & Details
    structured = result.get("structured_data")
    detail_bullets: list[str] = []
    for label, keys in (
        ("Correlation", ("correlation", "cross_signal_correlation")),
        ("Critic Review", ("critic", "critic_review", "uncertainty_review")),
        ("OWASP Posture", ("owasp", "owasp_posture")),
    ):
        preview = _extract_section_preview(structured, keys)
        if preview:
            detail_bullets.append(f"{label}: {preview}")
    if not detail_bullets and result.get("markdown"):
        snippet = str(result["markdown"]).replace("\n", " ").strip()
        detail_bullets.append(f"Report excerpt: {snippet[:380]}")
    _add_slide_bullets(prs.slides.add_slide(blank), "Correlation, Critic Review & Details", detail_bullets)

    # Slide 5: Compliance Gaps & Proposed Containment
    action_bullets = [f"Compliance gap: {g}" for g in summary.get("compliance_gaps", [])[:5]]
    action_bullets += [f"Proposed containment: {a}" for a in summary.get("containment_actions", [])[:6]]
    _add_slide_bullets(
        prs.slides.add_slide(blank),
        "Compliance Gaps & Proposed Containment",
        action_bullets,
        subtitle="Containment actions are proposals only — executed manually after human review.",
    )

    out_path.parent.mkdir(parents=True, exist_ok=True)
    prs.save(str(out_path))
    return out_path


def build_docx_report(summary: dict[str, Any], result: dict[str, Any], out_path: Path) -> Path | None:
    """Build a structured DOCX report from the A2A assessment."""
    try:
        from docx import Document
    except ImportError:
        print("[warn] python-docx is not installed; skipping DOCX generation.", file=sys.stderr)
        return None

    doc = Document()
    doc.add_heading("SecAgents A2A Security Assessment Report", level=0)

    agent = result.get("agent", {})
    doc.add_paragraph(
        f"Repository: {summary.get('repository', 'n/a')} | "
        f"Commit: {str(summary.get('commit_sha', ''))[:12] or 'n/a'} | "
        f"Protocol: {result.get('protocol', 'a2a-1.0')} | "
        f"Agent: {agent.get('name', 'SecAgents')} {agent.get('version', '')}".strip()
    )

    doc.add_heading("Executive Summary", level=1)
    metrics_rows = [
        ("Overall Risk", str(summary.get("overall_risk", "UNKNOWN"))),
        ("Total Findings", str(summary.get("total_findings", 0))),
        ("Critical", str(summary.get("critical_count", 0))),
        ("High", str(summary.get("high_count", 0))),
        ("Medium", str(summary.get("medium_count", 0))),
        ("Low", str(summary.get("low_count", 0))),
        ("OWASP AI Score", str(summary.get("owasp_score") if summary.get("owasp_score") is not None else "n/a")),
        ("Task ID", str(result.get("task_id") or "n/a")),
        ("CISA KEV Hits", ", ".join(summary.get("kev_hits", [])) or "None"),
        ("CVEs", ", ".join(summary.get("cves", [])[:15]) or "None"),
    ]
    tbl = doc.add_table(rows=1, cols=2)
    tbl.style = "Light Grid Accent 1"
    hdr = tbl.rows[0].cells
    hdr[0].text = "Metric"
    hdr[1].text = "Value"
    for key, val in metrics_rows:
        row = tbl.add_row().cells
        row[0].text = key
        row[1].text = val

    doc.add_heading("Top Findings", level=1)
    top_findings = summary.get("top_findings", [])
    if top_findings:
        ftbl = doc.add_table(rows=1, cols=4)
        ftbl.style = "Light Grid Accent 1"
        fhdr = ftbl.rows[0].cells
        fhdr[0].text = "Severity"
        fhdr[1].text = "ID"
        fhdr[2].text = "Title"
        fhdr[3].text = "Remediation"
        for f in top_findings[:25]:
            row = ftbl.add_row().cells
            row[0].text = str(f.get("severity", "INFO"))
            row[1].text = str(f.get("id", ""))
            row[2].text = str(f.get("title", ""))
            row[3].text = str(f.get("remediation", ""))
    else:
        doc.add_paragraph("No structured findings reported.")

    gaps = summary.get("compliance_gaps", [])
    if gaps:
        doc.add_heading("Compliance Gaps", level=1)
        for g in gaps:
            doc.add_paragraph(str(g), style="List Bullet")

    actions = summary.get("containment_actions", [])
    if actions:
        doc.add_heading("Proposed Containment Actions (Manual Review)", level=1)
        for a in actions:
            doc.add_paragraph(str(a), style="List Bullet")

    md_text = str(result.get("markdown") or "").strip()
    if md_text:
        doc.add_heading("Full SecAgents A2A Report", level=1)
        for block in md_text.splitlines():
            doc.add_paragraph(block[:2000])

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc.save(str(out_path))
    return out_path


def build_xlsx_report(summary: dict[str, Any], result: dict[str, Any], out_path: Path) -> Path | None:
    """Build a multi-sheet XLSX workbook from the A2A assessment."""
    try:
        from openpyxl import Workbook
        from openpyxl.styles import Font, PatternFill
    except ImportError:
        print("[warn] openpyxl is not installed; skipping XLSX generation.", file=sys.stderr)
        return None

    wb = Workbook()
    header_fill = PatternFill(start_color="1E293B", end_color="1E293B", fill_type="solid")
    header_font = Font(color="FFFFFF", bold=True)

    def _style_header(ws: Any, row_idx: int = 1) -> None:
        for cell in ws[row_idx]:
            cell.fill = header_fill
            cell.font = header_font

    # Sheet 1: Summary
    ws_sum = wb.active
    ws_sum.title = "Summary"
    ws_sum.append(["Metric", "Value"])
    _style_header(ws_sum)
    agent = result.get("agent", {})
    for key, val in [
        ("Repository", summary.get("repository", "n/a")),
        ("Commit SHA", summary.get("commit_sha", "")),
        ("Protocol", result.get("protocol", "a2a-1.0")),
        ("Agent", f"{agent.get('name', 'SecAgents')} {agent.get('version', '')}".strip()),
        ("Task ID", result.get("task_id", "")),
        ("Task State", result.get("state", "")),
        ("Overall Risk", summary.get("overall_risk", "UNKNOWN")),
        ("Total Findings", summary.get("total_findings", 0)),
        ("Critical", summary.get("critical_count", 0)),
        ("High", summary.get("high_count", 0)),
        ("Medium", summary.get("medium_count", 0)),
        ("Low", summary.get("low_count", 0)),
        ("OWASP AI Score", summary.get("owasp_score") if summary.get("owasp_score") is not None else "n/a"),
        ("Blocking Findings", "YES" if summary.get("has_blocking_findings") else "NO"),
        ("CISA KEV Hits", ", ".join(summary.get("kev_hits", [])) or "None"),
    ]:
        ws_sum.append([key, val])
    ws_sum.column_dimensions["A"].width = 24
    ws_sum.column_dimensions["B"].width = 64

    # Sheet 2: Findings
    ws_find = wb.create_sheet("Findings")
    ws_find.append(["Severity", "ID", "Domain", "Title", "Description", "Remediation", "Reference"])
    _style_header(ws_find)
    for f in summary.get("top_findings", []):
        ws_find.append([
            f.get("severity", ""),
            f.get("id", ""),
            f.get("domain", ""),
            f.get("title", ""),
            f.get("description", ""),
            f.get("remediation", ""),
            f.get("cis_reference", ""),
        ])
    for col, width in (("A", 12), ("B", 20), ("C", 16), ("D", 44), ("E", 50), ("F", 44), ("G", 22)):
        ws_find.column_dimensions[col].width = width

    # Sheet 3: Compliance & Containment
    ws_cc = wb.create_sheet("Compliance & Containment")
    ws_cc.append(["Type", "Item"])
    _style_header(ws_cc)
    for g in summary.get("compliance_gaps", []):
        ws_cc.append(["Compliance Gap", g])
    for a in summary.get("containment_actions", []):
        ws_cc.append(["Proposed Containment", a])
    ws_cc.column_dimensions["A"].width = 26
    ws_cc.column_dimensions["B"].width = 90

    # Sheet 4: CVEs
    ws_cve = wb.create_sheet("CVEs")
    ws_cve.append(["CVE ID", "In CISA KEV"])
    _style_header(ws_cve)
    kev_set = set(summary.get("kev_hits", []))
    for cid in summary.get("cves", []):
        ws_cve.append([cid, "YES" if cid in kev_set else "NO"])
    ws_cve.column_dimensions["A"].width = 22
    ws_cve.column_dimensions["B"].width = 16

    out_path.parent.mkdir(parents=True, exist_ok=True)
    wb.save(str(out_path))
    return out_path


def build_pdf_report(summary: dict[str, Any], result: dict[str, Any], out_path: Path) -> Path | None:
    """Build a formatted PDF report via ReportLab, XML-escaping all dynamic text."""
    try:
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import letter
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    except ImportError:
        print("[warn] reportlab is not installed; skipping PDF generation.", file=sys.stderr)
        return None

    out_path.parent.mkdir(parents=True, exist_ok=True)
    doc = SimpleDocTemplate(
        str(out_path),
        pagesize=letter,
        leftMargin=36,
        rightMargin=36,
        topMargin=36,
        bottomMargin=36,
        title="SecAgents A2A Security Assessment Report",
    )
    styles = getSampleStyleSheet()
    body_style = ParagraphStyle("BodyCompact", parent=styles["BodyText"], fontSize=9, leading=12)
    cell_style = ParagraphStyle("CellCompact", parent=styles["BodyText"], fontSize=8, leading=10)
    code_style = ParagraphStyle("CodeCompact", parent=styles["Code"], fontSize=7.5, leading=9.5)

    def _safe_p(text: Any, style: Any = body_style) -> Paragraph:
        return Paragraph(xml_escape(str(text or "")), style)

    risk = str(summary.get("overall_risk", "UNKNOWN")).upper()
    risk_hex = {
        "CRITICAL": "#C00000",
        "HIGH": "#D95F02",
        "MEDIUM": "#BF9000",
        "LOW": "#228B22",
    }.get(risk, "#505A6E")

    agent = result.get("agent", {})
    story: list[Any] = [
        Paragraph("SecAgents A2A Security Assessment Report", styles["Title"]),
        Spacer(1, 8),
        _safe_p(
            f"Repository: {summary.get('repository', 'n/a')} | "
            f"Commit: {str(summary.get('commit_sha', ''))[:12] or 'n/a'} | "
            f"Protocol: {result.get('protocol', 'a2a-1.0')} | "
            f"Agent: {agent.get('name', 'SecAgents')} {agent.get('version', '')}".strip()
        ),
        Spacer(1, 10),
    ]

    # Summary Table
    summary_data = [
        [_safe_p("Metric", cell_style), _safe_p("Value", cell_style)],
        [_safe_p("Overall Risk", cell_style), Paragraph(f"<b><font color='{risk_hex}'>{xml_escape(risk)}</font></b>", cell_style)],
        [_safe_p("Total Findings", cell_style), _safe_p(summary.get("total_findings", 0), cell_style)],
        [
            _safe_p("C / H / M / L", cell_style),
            _safe_p(
                f"{summary.get('critical_count', 0)} / {summary.get('high_count', 0)} / "
                f"{summary.get('medium_count', 0)} / {summary.get('low_count', 0)}",
                cell_style,
            ),
        ],
        [_safe_p("OWASP AI Score", cell_style), _safe_p(summary.get("owasp_score") if summary.get("owasp_score") is not None else "n/a", cell_style)],
        [_safe_p("Task ID", cell_style), _safe_p(result.get("task_id") or "n/a", cell_style)],
        [_safe_p("CISA KEV Hits", cell_style), _safe_p(", ".join(summary.get("kev_hits", [])) or "None", cell_style)],
    ]
    sum_table = Table(summary_data, colWidths=[150, 390], repeatRows=1)
    sum_table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
            ]
        )
    )
    story.extend([Paragraph("Executive Summary", styles["Heading2"]), sum_table, Spacer(1, 12)])

    # Top Findings Table
    story.append(Paragraph("Top Findings", styles["Heading2"]))
    top_findings = summary.get("top_findings", [])
    if top_findings:
        rows = [[_safe_p("Severity", cell_style), _safe_p("ID", cell_style), _safe_p("Title", cell_style), _safe_p("Remediation", cell_style)]]
        for f in top_findings[:20]:
            rows.append(
                [
                    _safe_p(f.get("severity", "INFO"), cell_style),
                    _safe_p(f.get("id", ""), cell_style),
                    _safe_p(f.get("title", ""), cell_style),
                    _safe_p(f.get("remediation", ""), cell_style),
                ]
            )
        ft = Table(rows, colWidths=[60, 90, 200, 190], repeatRows=1)
        ft.setStyle(
            TableStyle(
                [
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#1E293B")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#CBD5E1")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#F8FAFC")]),
                ]
            )
        )
        story.append(ft)
    else:
        story.append(_safe_p("No structured findings reported."))
    story.append(Spacer(1, 12))

    # Compliance Gaps & Containment
    gaps = summary.get("compliance_gaps", [])
    if gaps:
        story.append(Paragraph("Compliance Gaps", styles["Heading2"]))
        for g in gaps:
            story.append(_safe_p(f"• {g}"))
        story.append(Spacer(1, 8))

    actions = summary.get("containment_actions", [])
    if actions:
        story.append(Paragraph("Proposed Containment Actions (Manual Review)", styles["Heading2"]))
        for a in actions:
            story.append(_safe_p(f"• {a}"))
        story.append(Spacer(1, 8))

    md_text = str(result.get("markdown") or "").strip()
    if md_text:
        story.append(Paragraph("Full SecAgents A2A Report Excerpt", styles["Heading2"]))
        excerpt = md_text[:12_000]
        for line in excerpt.splitlines()[:250]:
            story.append(_safe_p(line if line.strip() else " ", code_style))

    doc.build(story)
    return out_path


def generate_all_reports(
    result: dict[str, Any],
    repo_url: str,
    reports_dir: Path = REPORTS_DIR,
) -> dict[str, Any]:
    """Write all 6 report formats (MD, JSON, PPTX, DOCX, XLSX, PDF) + secagents-summary.json."""
    reports_dir.mkdir(parents=True, exist_ok=True)
    summary = dict(result.get("summary", {}))
    summary["repository"] = os.environ.get("GITHUB_REPOSITORY") or repo_url
    summary["commit_sha"] = os.environ.get("GITHUB_SHA", "")
    summary["protocol"] = result.get("protocol", "a2a-1.0")
    summary["a2a_task_id"] = result.get("task_id", "")

    generated_files: list[str] = []

    # JSON full report
    json_payload = {
        "protocol": result.get("protocol", "a2a-1.0"),
        "agent": result.get("agent", {}),
        "endpoint_url": result.get("endpoint_url", ""),
        "task_id": result.get("task_id", ""),
        "context_id": result.get("context_id", ""),
        "state": result.get("state", ""),
        "summary": summary,
        "structured_data": result.get("structured_data"),
        "markdown": result.get("markdown", ""),
    }
    (reports_dir / "secagents-report.json").write_text(
        json.dumps(json_payload, indent=2, default=str),
        encoding="utf-8",
    )
    generated_files.append("json")

    # Binary office/PDF reports
    summary["generated_files"] = list(generated_files)
    if build_pptx_report(summary, result, reports_dir / "secagents-report.pptx") is not None:
        generated_files.append("pptx")
    if build_docx_report(summary, result, reports_dir / "secagents-report.docx") is not None:
        generated_files.append("docx")
    if build_xlsx_report(summary, result, reports_dir / "secagents-report.xlsx") is not None:
        generated_files.append("xlsx")
    if build_pdf_report(summary, result, reports_dir / "secagents-report.pdf") is not None:
        generated_files.append("pdf")

    # Markdown report (include final list of generated files)
    generated_files.insert(0, "md")
    summary["generated_files"] = list(generated_files)
    combined_md = render_markdown_report(repo_url, {**result, "summary": summary})
    (reports_dir / "secagents-report.md").write_text(combined_md, encoding="utf-8")

    # Summary JSON consumed by post_approval_notify.py
    (reports_dir / "secagents-summary.json").write_text(
        json.dumps(summary, indent=2, default=str),
        encoding="utf-8",
    )
    return summary


def write_github_outputs(
    summary: dict[str, Any],
    task_id: str = "",
    agent_version: str = "",
    output_path: str | None = None,
) -> None:
    """Write assessment metrics to GITHUB_OUTPUT when running in GitHub Actions."""
    path = os.environ.get("GITHUB_OUTPUT", "") if output_path is None else output_path
    if not path:
        return
    with open(path, "a", encoding="utf-8") as handle:
        handle.write(f"overall_risk={summary.get('overall_risk', 'UNKNOWN')}\n")
        handle.write(f"critical_count={summary.get('critical_count', 0)}\n")
        handle.write(f"high_count={summary.get('high_count', 0)}\n")
        handle.write(f"medium_count={summary.get('medium_count', 0)}\n")
        handle.write(f"low_count={summary.get('low_count', 0)}\n")
        handle.write(f"total_findings={summary.get('total_findings', 0)}\n")
        handle.write(f"has_blocking_findings={'true' if summary.get('has_blocking_findings') else 'false'}\n")
        handle.write(f"has_any_findings={'true' if summary.get('has_any_findings') else 'false'}\n")
        handle.write(f"a2a_task_id={task_id}\n")
        handle.write(f"a2a_agent_version={agent_version}\n")


def run_a2a_assessment(workspace_root: Path = Path("."), reports_dir: Path = REPORTS_DIR) -> int:
    api_key = os.environ.get("SECAGENTS_API_KEY", "").strip()
    if not api_key:
        print(
            "[error] SECAGENTS_API_KEY secret is not set. Add it under "
            "Repository Settings -> Secrets and variables -> Actions.",
            file=sys.stderr,
        )
        return 1

    base_url = resolve_base_url(os.environ.get("SECAGENTS_A2A_BASE_URL", DEFAULT_A2A_BASE_URL))
    repo_url = os.environ.get("REPO_URL", "").strip()
    is_private = os.environ.get("IS_PRIVATE", "false").strip().lower() == "true"
    demo_mode = os.environ.get("DEMO_MODE", "false").strip().lower() == "true"

    requirements = ""
    dockerfile = ""
    config = ""
    code_bundle = ""

    if not demo_mode:
        requirements = extract_requirements_text(workspace_root)
        dockerfile_path = workspace_root / "Dockerfile"
        if dockerfile_path.is_file() and not _is_excluded_path(dockerfile_path):
            dockerfile = dockerfile_path.read_text(encoding="utf-8", errors="ignore")[:MAX_FILE_BYTES]
        config = collect_config_yaml(workspace_root)
        if is_private or not repo_url:
            code_bundle = collect_workspace_code_bundle(workspace_root)

    print(f"[info] Running SecAgents A2A v1.0 assessment against {base_url} (demo={demo_mode}, private={is_private})...")
    try:
        result = send_a2a_assessment(
            code=code_bundle,
            repo_url=repo_url,
            requirements=requirements,
            dockerfile=dockerfile,
            config=config,
            demo_mode=demo_mode,
            is_private=is_private,
            base_url=base_url,
            api_key=api_key,
            timeout=300.0,
            max_attempts=3,
            retry_base_delay=15.0,
        )
    except SecAgentsA2AError as exc:
        print(f"[error] SecAgents A2A assessment failed: {exc}", file=sys.stderr)
        return 1

    summary = generate_all_reports(result, repo_url=repo_url, reports_dir=reports_dir)
    write_github_outputs(
        summary,
        task_id=str(result.get("task_id", "")),
        agent_version=str(result.get("agent", {}).get("version", "")),
    )
    print(
        f"[info] A2A assessment complete: risk={summary['overall_risk']} "
        f"C={summary['critical_count']} H={summary['high_count']} "
        f"M={summary['medium_count']} L={summary['low_count']} "
        f"blocking={summary['has_blocking_findings']} files={summary['generated_files']}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(run_a2a_assessment())
