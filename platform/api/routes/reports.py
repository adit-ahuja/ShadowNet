import uuid
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import FileResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from core.database import get_db
from core.models import Report, Scan, ScanStatus
from reports.generator import ReportGenerator

router = APIRouter()


@router.get("/{scan_id}/download")
async def download_report_pdf(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Report).where(Report.scan_id == scan_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(404, "Report not found — scan may still be running")
    if not report.pdf_path:
        raise HTTPException(404, "PDF not generated for this scan")
    return FileResponse(
        report.pdf_path,
        media_type="application/pdf",
        filename=f"shadownet-report-{scan_id}.pdf",
    )


@router.get("/{scan_id}/markdown")
async def download_report_markdown(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Report).where(Report.scan_id == scan_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(404, "Report not found")
    if not report.markdown_path:
        raise HTTPException(404, "Markdown not generated for this scan")
    return FileResponse(
        report.markdown_path,
        media_type="text/markdown",
        filename=f"shadownet-report-{scan_id}.md",
    )


@router.get("/{scan_id}/summary")
async def get_report_summary(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Report).where(Report.scan_id == scan_id))
    report = result.scalar_one_or_none()
    if not report:
        raise HTTPException(404, "Report not found")
    return report.summary


@router.post("/{scan_id}/regenerate", status_code=202)
async def regenerate_report(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status != ScanStatus.COMPLETED:
        raise HTTPException(400, "Scan is not completed yet")
    rg = ReportGenerator()
    report = await rg.generate(db, scan_id)
    return {"status": "regenerated", "scan_id": str(scan_id)}
