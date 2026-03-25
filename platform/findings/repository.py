import uuid
from datetime import datetime
from typing import Optional

from sqlalchemy import select, update, func
from sqlalchemy.ext.asyncio import AsyncSession

from core.models import Finding, FindingStatus, Severity, VulnType
from findings.dedup import dedup_finding
from reports.cvss import score_finding, CVSSVector


class FindingRepository:
    def __init__(self, db: AsyncSession):
        self.db = db

    async def ingest(
        self,
        scan_id: uuid.UUID,
        target_id: uuid.UUID,
        raw: dict,
    ) -> tuple[Finding, bool]:
        """
        Main ingest path called after each scan.
        raw dict is the JSON contract from Dev 1's agent.

        Expected keys:
          vuln_type, title, endpoint, http_method, parameter,
          payload, evidence, description, suggested_fix,
          confidence, cvss_vector (optional)
        """
        vuln_type = VulnType(raw["vuln_type"])

        # Score it
        custom_vector = None
        if raw.get("cvss_vector"):
            try:
                custom_vector = CVSSVector.from_string(raw["cvss_vector"])
            except Exception:
                pass

        vector, score, severity = score_finding(vuln_type, custom_vector)

        finding = Finding(
            scan_id=scan_id,
            vuln_type=vuln_type,
            title=raw["title"],
            endpoint=raw["endpoint"],
            http_method=raw.get("http_method"),
            parameter=raw.get("parameter"),
            payload=raw.get("payload"),
            evidence=raw.get("evidence"),
            description=raw.get("description"),
            suggested_fix=raw.get("suggested_fix"),
            confidence=float(raw.get("confidence", 1.0)),
            cvss_vector=vector.to_string(),
            cvss_score=score,
            severity=severity,
        )

        finding, is_new = await dedup_finding(self.db, target_id, finding)

        if is_new:
            self.db.add(finding)

        await self.db.flush()
        return finding, is_new

    async def get(self, finding_id: uuid.UUID) -> Optional[Finding]:
        result = await self.db.execute(
            select(Finding).where(Finding.id == finding_id)
        )
        return result.scalar_one_or_none()

    async def list_for_scan(
        self,
        scan_id: uuid.UUID,
        min_severity: Optional[Severity] = None,
    ) -> list[Finding]:
        q = select(Finding).where(Finding.scan_id == scan_id)
        if min_severity:
            severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
            allowed = severity_order[:severity_order.index(min_severity) + 1]
            q = q.where(Finding.severity.in_(allowed))
        result = await self.db.execute(q)
        return list(result.scalars().all())

    async def list_for_target(
        self,
        target_id: uuid.UUID,
        status: Optional[FindingStatus] = None,
    ) -> list[Finding]:
        q = (
            select(Finding)
            .join(Finding.scan)
            .where(Finding.scan.has(target_id=target_id))
        )
        if status:
            q = q.where(Finding.status == status)
        result = await self.db.execute(q)
        return list(result.scalars().all())

    async def mark_fixed(self, finding_id: uuid.UUID) -> Optional[Finding]:
        await self.db.execute(
            update(Finding)
            .where(Finding.id == finding_id)
            .values(status=FindingStatus.FIXED, fixed_at=datetime.utcnow())
        )
        return await self.get(finding_id)

    async def set_pr(
        self,
        finding_id: uuid.UUID,
        pr_url: str,
        pr_number: int,
        branch: str,
    ) -> Optional[Finding]:
        await self.db.execute(
            update(Finding)
            .where(Finding.id == finding_id)
            .values(
                fix_pr_url=pr_url,
                fix_pr_number=pr_number,
                fix_branch=branch,
            )
        )
        return await self.get(finding_id)

    async def severity_summary(self, scan_id: uuid.UUID) -> dict[str, int]:
        rows = await self.db.execute(
            select(Finding.severity, func.count(Finding.id))
            .where(Finding.scan_id == scan_id)
            .group_by(Finding.severity)
        )
        return {str(row[0].value): row[1] for row in rows}

    async def has_severity(self, scan_id: uuid.UUID, threshold: Severity) -> bool:
        severity_order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        blocking = severity_order[:severity_order.index(threshold) + 1]
        result = await self.db.execute(
            select(Finding.id)
            .where(Finding.scan_id == scan_id, Finding.severity.in_(blocking))
            .limit(1)
        )
        return result.scalar_one_or_none() is not None
