"""
Report Generator
Renders the Jinja2 markdown template and converts to PDF via WeasyPrint.
"""
import logging
import os
import uuid
from datetime import datetime
from pathlib import Path

from jinja2 import Environment, FileSystemLoader
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from core.config import get_settings
from core.models import Scan, Finding, Report
from findings.repository import FindingRepository

logger = logging.getLogger(__name__)
settings = get_settings()

TEMPLATES_DIR = Path(__file__).parent / "templates"


def _build_summary(findings: list[Finding]) -> dict:
    counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for f in findings:
        if f.severity:
            counts[f.severity.value] = counts.get(f.severity.value, 0) + 1
    counts["total"] = sum(counts.values())
    return counts


class ReportGenerator:
    def __init__(self):
        self._env = Environment(
            loader=FileSystemLoader(str(TEMPLATES_DIR)),
            autoescape=False,
        )
        os.makedirs(settings.REPORTS_DIR, exist_ok=True)

    async def generate(
        self, db: AsyncSession, scan_id: uuid.UUID
    ) -> Report:
        # Load scan + target
        result = await db.execute(
            select(Scan)
            .where(Scan.id == scan_id)
            .options(selectinload(Scan.target))
        )
        scan = result.scalar_one()

        repo = FindingRepository(db)
        findings = await repo.list_for_scan(scan_id)
        summary = _build_summary(findings)

        report_date = datetime.utcnow().strftime("%Y-%m-%d %H:%M UTC")

        # Render markdown
        template = self._env.get_template("report.md.j2")
        markdown = template.render(
            scan=scan,
            findings=sorted(findings, key=lambda f: f.cvss_score or 0, reverse=True),
            summary=summary,
            report_date=report_date,
        )

        md_path = os.path.join(settings.REPORTS_DIR, f"scan-{scan_id}.md")
        with open(md_path, "w") as fh:
            fh.write(markdown)

        pdf_path = os.path.join(settings.REPORTS_DIR, f"scan-{scan_id}.pdf")
        try:
            self._render_pdf(markdown, pdf_path)
        except Exception as e:
            logger.warning(f"[report] PDF render failed (markdown still saved): {e}")
            pdf_path = None

        # Upsert report record
        result = await db.execute(select(Report).where(Report.scan_id == scan_id))
        report = result.scalar_one_or_none()
        if report is None:
            report = Report(scan_id=scan_id)
            db.add(report)

        report.markdown_path = md_path
        report.pdf_path = pdf_path
        report.summary = summary
        report.generated_at = datetime.utcnow()
        await db.flush()

        logger.info(f"[report] Generated for scan {scan_id}: {md_path}")
        return report

    def _render_pdf(self, markdown_text: str, output_path: str):
        """Convert markdown → HTML → PDF using WeasyPrint."""
        import markdown as md_lib
        from weasyprint import HTML

        html_body = md_lib.markdown(
            markdown_text,
            extensions=["tables", "fenced_code"],
        )
        full_html = f"""<!DOCTYPE html>
<html>
<head>
<meta charset="utf-8">
<style>
  body {{ font-family: -apple-system, 'Segoe UI', sans-serif; font-size: 13px;
          line-height: 1.6; margin: 40px; color: #1a1a1a; }}
  h1 {{ color: #c0392b; border-bottom: 2px solid #c0392b; padding-bottom: 6px; }}
  h2 {{ color: #2c3e50; border-bottom: 1px solid #ddd; padding-bottom: 4px; }}
  h3 {{ color: #34495e; }}
  table {{ border-collapse: collapse; width: 100%; margin: 12px 0; }}
  th, td {{ border: 1px solid #ddd; padding: 6px 10px; text-align: left; }}
  th {{ background: #f5f5f5; font-weight: 600; }}
  code {{ background: #f4f4f4; padding: 1px 4px; border-radius: 3px;
          font-family: 'Courier New', monospace; font-size: 12px; }}
  pre  {{ background: #f4f4f4; padding: 12px; border-radius: 4px; overflow-x: auto;
          font-family: 'Courier New', monospace; font-size: 12px; }}
  blockquote {{ border-left: 4px solid #e74c3c; margin: 0; padding: 8px 16px;
                background: #fdf0f0; }}
  hr {{ border: none; border-top: 1px solid #eee; margin: 24px 0; }}
  @page {{ margin: 20mm; }}
</style>
</head>
<body>{html_body}</body>
</html>"""
        HTML(string=full_html).write_pdf(output_path)
