import uuid
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, BackgroundTasks
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from core.database import get_db
from core.models import Scan, ScanStatus, Target, Severity
from worker.tasks import run_scan

router = APIRouter()


class ScanTriggerRequest(BaseModel):
    target_id: uuid.UUID
    git_commit_sha: Optional[str] = None
    git_branch: Optional[str] = None
    ci_run_id: Optional[str] = None
    scope_endpoint: Optional[str] = None
    scope_modules: Optional[list[str]] = None


class ScanStatusResponse(BaseModel):
    id: uuid.UUID
    target_id: uuid.UUID
    status: ScanStatus
    triggered_by: Optional[str]
    duration_seconds: Optional[int]
    http_requests_fired: Optional[int]
    modules_run: Optional[list]
    cpu_seconds: Optional[float]
    memory_peak_mb: Optional[float]
    git_commit_sha: Optional[str]
    git_branch: Optional[str]
    started_at: Optional[datetime]
    completed_at: Optional[datetime]
    error_message: Optional[str]
    finding_counts: Optional[dict] = None

    class Config:
        from_attributes = True


@router.post("/", response_model=ScanStatusResponse, status_code=202)
async def trigger_scan(
    body: ScanTriggerRequest,
    db: AsyncSession = Depends(get_db),
):
    # Verify target exists
    result = await db.execute(select(Target).where(Target.id == body.target_id))
    target = result.scalar_one_or_none()
    if not target:
        raise HTTPException(404, "Target not found")

    scan = Scan(
        target_id=body.target_id,
        triggered_by="api",
        status=ScanStatus.PENDING,
        git_commit_sha=body.git_commit_sha,
        git_branch=body.git_branch,
        ci_run_id=body.ci_run_id,
        scope_endpoint=body.scope_endpoint,
        scope_modules=body.scope_modules,
    )
    db.add(scan)
    await db.flush()

    # Kick off Celery task
    run_scan.delay(str(scan.id))

    return scan


@router.get("/{scan_id}", response_model=ScanStatusResponse)
async def get_scan(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(
        select(Scan)
        .where(Scan.id == scan_id)
        .options(selectinload(Scan.findings))
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")

    response = ScanStatusResponse.model_validate(scan)
    # Attach severity summary
    counts: dict[str, int] = {}
    for f in scan.findings:
        key = f.severity.value if f.severity else "unknown"
        counts[key] = counts.get(key, 0) + 1
    response.finding_counts = counts
    return response


@router.get("/", response_model=list[ScanStatusResponse])
async def list_scans(
    target_id: Optional[uuid.UUID] = None,
    status: Optional[ScanStatus] = None,
    limit: int = 20,
    db: AsyncSession = Depends(get_db),
):
    q = select(Scan).order_by(Scan.created_at.desc()).limit(limit)
    if target_id:
        q = q.where(Scan.target_id == target_id)
    if status:
        q = q.where(Scan.status == status)
    result = await db.execute(q)
    return list(result.scalars().all())


@router.post("/{scan_id}/cancel", status_code=200)
async def cancel_scan(scan_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")
    if scan.status not in (ScanStatus.PENDING, ScanStatus.RUNNING):
        raise HTTPException(400, f"Cannot cancel scan in status: {scan.status.value}")
    scan.status = ScanStatus.CANCELLED
    return {"status": "cancelled"}
