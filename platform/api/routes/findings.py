import uuid
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from core.database import get_db
from core.models import Finding, FindingStatus, Severity, VulnType
from findings.repository import FindingRepository
from worker.tasks import create_fix_pr_task, run_targeted_rescan

router = APIRouter()


class FindingResponse(BaseModel):
    id: uuid.UUID
    scan_id: uuid.UUID
    vuln_type: VulnType
    title: str
    endpoint: str
    http_method: Optional[str]
    parameter: Optional[str]
    payload: Optional[str]
    evidence: Optional[str]
    description: Optional[str]
    suggested_fix: Optional[str]
    confidence: float
    cvss_vector: Optional[str]
    cvss_score: Optional[float]
    severity: Optional[Severity]
    status: FindingStatus
    fingerprint: Optional[str]
    first_seen_at: datetime
    last_seen_at: datetime
    recurrence_count: int
    fixed_at: Optional[datetime]
    fix_pr_url: Optional[str]
    fix_pr_number: Optional[int]

    class Config:
        from_attributes = True


class FindingStatusUpdate(BaseModel):
    status: FindingStatus


@router.get("/", response_model=list[FindingResponse])
async def list_findings(
    scan_id: Optional[uuid.UUID] = None,
    severity: Optional[Severity] = None,
    status: Optional[FindingStatus] = None,
    vuln_type: Optional[VulnType] = None,
    limit: int = 100,
    db: AsyncSession = Depends(get_db),
):
    q = select(Finding).order_by(Finding.cvss_score.desc().nullslast()).limit(limit)
    if scan_id:
        q = q.where(Finding.scan_id == scan_id)
    if severity:
        q = q.where(Finding.severity == severity)
    if status:
        q = q.where(Finding.status == status)
    if vuln_type:
        q = q.where(Finding.vuln_type == vuln_type)
    result = await db.execute(q)
    return list(result.scalars().all())


@router.get("/{finding_id}", response_model=FindingResponse)
async def get_finding(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    repo = FindingRepository(db)
    finding = await repo.get(finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    return finding


@router.patch("/{finding_id}/status", response_model=FindingResponse)
async def update_finding_status(
    finding_id: uuid.UUID,
    body: FindingStatusUpdate,
    db: AsyncSession = Depends(get_db),
):
    repo = FindingRepository(db)
    finding = await repo.get(finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    finding.status = body.status
    if body.status == FindingStatus.FIXED:
        finding.fixed_at = datetime.utcnow()
    return finding


@router.post("/{finding_id}/fix-pr", status_code=202)
async def trigger_fix_pr(
    finding_id: uuid.UUID,
    db: AsyncSession = Depends(get_db),
):
    """Manually trigger a fix PR for a finding."""
    repo = FindingRepository(db)
    finding = await repo.get(finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")

    # Get github_repo from the target
    from sqlalchemy.orm import selectinload
    from core.models import Scan
    result = await db.execute(
        select(Scan).where(Scan.id == finding.scan_id).options(selectinload(Scan.target))
    )
    scan = result.scalar_one()
    if not scan.target.github_repo:
        raise HTTPException(400, "Target has no github_repo configured")

    create_fix_pr_task.delay(
        str(finding_id),
        scan.target.github_repo,
        scan.target.github_branch or "main",
    )
    return {"status": "queued", "finding_id": str(finding_id)}


@router.post("/{finding_id}/rescan", status_code=202)
async def trigger_rescan(finding_id: uuid.UUID, db: AsyncSession = Depends(get_db)):
    """Manually trigger a targeted re-scan for a finding."""
    repo = FindingRepository(db)
    finding = await repo.get(finding_id)
    if not finding:
        raise HTTPException(404, "Finding not found")
    run_targeted_rescan.delay(str(finding_id))
    return {"status": "queued", "finding_id": str(finding_id)}
