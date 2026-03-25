"""
CI/CD Deployment Gate

Called by the GitHub Action at the end of a scan.
Returns pass/fail based on severity threshold and scan results.

Flow:
  1. GitHub Action triggers POST /api/v1/scans/ → gets scan_id
  2. Action polls GET /api/v1/gate/{scan_id} until status = completed | failed
  3. Gate returns { pass: bool, reason: str, findings_summary: dict }
  4. Action fails the build if pass=false
"""
import uuid
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from sqlalchemy.orm import selectinload

from core.config import get_settings
from core.database import get_db
from core.models import Scan, ScanStatus, Severity, Target
from findings.repository import FindingRepository

router = APIRouter()
settings = get_settings()

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


class GateResult(BaseModel):
    scan_id: uuid.UUID
    status: ScanStatus
    passed: bool
    reason: str
    fail_on_severity: str
    findings_summary: dict
    report_url: Optional[str]
    duration_seconds: Optional[int]


@router.get("/{scan_id}", response_model=GateResult)
async def check_gate(
    scan_id: uuid.UUID,
    fail_on: Optional[str] = None,
    override: bool = False,
    db: AsyncSession = Depends(get_db),
):
    """
    Returns the gate result for a scan.

    - fail_on: override the target's configured threshold (critical|high|medium|low)
    - override: if true and ALLOW_OVERRIDE is enabled, always pass (emergency bypass)
    """
    result = await db.execute(
        select(Scan)
        .where(Scan.id == scan_id)
        .options(selectinload(Scan.target))
    )
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan not found")

    # Still running
    if scan.status in (ScanStatus.PENDING, ScanStatus.RUNNING):
        return GateResult(
            scan_id=scan_id,
            status=scan.status,
            passed=False,
            reason="Scan still in progress",
            fail_on_severity=fail_on or scan.target.fail_on_severity,
            findings_summary={},
            report_url=None,
            duration_seconds=None,
        )

    if scan.status == ScanStatus.FAILED:
        return GateResult(
            scan_id=scan_id,
            status=scan.status,
            passed=False,
            reason=f"Scan failed: {scan.error_message or 'unknown error'}",
            fail_on_severity=fail_on or scan.target.fail_on_severity,
            findings_summary={},
            report_url=None,
            duration_seconds=scan.duration_seconds,
        )

    # Scan completed — evaluate findings
    threshold_str = fail_on or scan.target.fail_on_severity or settings.DEFAULT_FAIL_SEVERITY
    try:
        threshold = Severity(threshold_str)
    except ValueError:
        threshold = Severity.HIGH

    repo = FindingRepository(db)
    summary = await repo.severity_summary(scan_id)
    has_blocking = await repo.has_severity(scan_id, threshold)

    report_url = f"/api/v1/reports/{scan_id}/download"

    if override and settings.ALLOW_OVERRIDE:
        return GateResult(
            scan_id=scan_id,
            status=scan.status,
            passed=True,
            reason="Gate overridden by CI flag",
            fail_on_severity=threshold_str,
            findings_summary=summary,
            report_url=report_url,
            duration_seconds=scan.duration_seconds,
        )

    if has_blocking:
        blocking_sevs = [
            s.value for s in SEVERITY_ORDER[:SEVERITY_ORDER.index(threshold) + 1]
            if summary.get(s.value, 0) > 0
        ]
        reason = f"Found {', '.join(blocking_sevs)} severity findings — deployment blocked"
        passed = False
    else:
        reason = "No findings at or above threshold — deployment allowed"
        passed = True

    return GateResult(
        scan_id=scan_id,
        status=scan.status,
        passed=passed,
        reason=reason,
        fail_on_severity=threshold_str,
        findings_summary=summary,
        report_url=report_url,
        duration_seconds=scan.duration_seconds,
    )
