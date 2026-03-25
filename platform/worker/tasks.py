"""
Celery Worker Tasks

All heavy lifting runs here, off the request path:
  - run_scan: full sandbox execution + findings ingest + report + notifications + PR
  - run_targeted_rescan: scoped re-scan after a fix PR merges
  - create_fix_pr_task: opens a GitHub PR for a single finding
  - check_pr_merge_status: polls merged PRs and schedules re-scans
"""
import asyncio
import json
import logging
import uuid
from datetime import datetime
from typing import Optional

from celery import Celery
from sqlalchemy import select

from core.config import get_settings

settings = get_settings()
logger = logging.getLogger(__name__)

celery_app = Celery(
    "shadownet",
    broker=settings.CELERY_BROKER_URL,
    backend=settings.CELERY_RESULT_BACKEND,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    timezone="UTC",
    enable_utc=True,
    task_track_started=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
)


def _run_async(coro):
    return asyncio.get_event_loop().run_until_complete(coro)


# ─── Main scan task ───────────────────────────────────────────────────────────

@celery_app.task(bind=True, name="tasks.run_scan", max_retries=1)
def run_scan(self, scan_id: str):
    """
    Full scan pipeline:
    1. Update scan status → RUNNING
    2. Spin up Docker sandbox
    3. Parse agent output (findings JSON from /output)
    4. Ingest findings with dedup + CVSS scoring
    5. Generate markdown + PDF report
    6. Open fix PRs for high/critical findings
    7. Dispatch notifications
    8. Update scan status → COMPLETED / FAILED
    """
    _run_async(_run_scan_async(uuid.UUID(scan_id)))


async def _run_scan_async(scan_id: uuid.UUID):
    from core.database import AsyncSessionLocal
    from core.models import Scan, ScanStatus, Severity
    from sandbox.manager import get_sandbox_manager, SandboxSpec
    from findings.repository import FindingRepository
    from reports.generator import ReportGenerator
    from notifications.webhooks import dispatch_finding_notifications
    from sqlalchemy.orm import selectinload

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(Scan).where(Scan.id == scan_id).options(selectinload(Scan.target))
        )
        scan = result.scalar_one()

        # Mark running
        scan.status = ScanStatus.RUNNING
        scan.started_at = datetime.utcnow()
        await db.commit()

        try:
            spec = SandboxSpec(
                scan_id=scan_id,
                target_url=scan.target.url,
                scope_endpoint=scan.scope_endpoint,
                scope_modules=scan.scope_modules,
                scope_payload_hint=scan.scope_payload_hint,
            )

            manager = get_sandbox_manager()
            sandbox_result = await manager.run(spec)

            # Update scan metrics
            scan.container_id = sandbox_result.container_id
            scan.duration_seconds = int(sandbox_result.duration_seconds)
            scan.cpu_seconds = sandbox_result.cpu_seconds
            scan.memory_peak_mb = sandbox_result.memory_peak_mb

            if sandbox_result.exit_code != 0:
                raise RuntimeError(f"Agent exited with code {sandbox_result.exit_code}: {sandbox_result.stderr[:512]}")

            # Parse findings from agent stdout (newline-delimited JSON)
            repo = FindingRepository(db)
            new_findings = []
            for line in sandbox_result.stdout.splitlines():
                line = line.strip()
                if not line or not line.startswith("{"):
                    continue
                try:
                    raw = json.loads(line)
                    finding, is_new = await repo.ingest(scan_id, scan.target_id, raw)
                    new_findings.append((finding, is_new))
                except Exception as e:
                    logger.warning(f"[task] Could not ingest finding: {e} — line: {line[:120]}")

            # Also check http_requests_fired from a summary line
            for line in sandbox_result.stdout.splitlines():
                if line.startswith("SUMMARY:"):
                    try:
                        summary = json.loads(line[8:])
                        scan.http_requests_fired = summary.get("http_requests")
                        scan.modules_run = summary.get("modules_run")
                    except Exception:
                        pass

            await db.commit()

            # Generate report
            rg = ReportGenerator()
            report = await rg.generate(db, scan_id)
            report_url = f"/api/v1/reports/{scan_id}/download"

            # Fix PRs + notifications
            from core.models import WebhookSubscription
            subs_result = await db.execute(
                select(WebhookSubscription).where(
                    WebhookSubscription.target_id == scan.target_id,
                    WebhookSubscription.enabled == True
                )
            )
            subscriptions = list(subs_result.scalars().all())

            for finding, is_new in new_findings:
                # Only open PRs for new confirmed high/critical findings
                if is_new and finding.severity in (Severity.CRITICAL, Severity.HIGH):
                    if scan.target.github_repo:
                        create_fix_pr_task.delay(
                            str(finding.id),
                            scan.target.github_repo,
                            scan.target.github_branch or "main",
                            report_url,
                        )

                if is_new:
                    await dispatch_finding_notifications(
                        finding, scan.target.name or scan.target.url, subscriptions, report_url
                    )

            scan.status = ScanStatus.COMPLETED
            scan.completed_at = datetime.utcnow()
            await db.commit()
            logger.info(f"[task] Scan {scan_id} completed — {len(new_findings)} findings")

        except Exception as e:
            logger.error(f"[task] Scan {scan_id} failed: {e}")
            scan.status = ScanStatus.FAILED
            scan.error_message = str(e)[:1024]
            scan.completed_at = datetime.utcnow()
            await db.commit()
            raise


# ─── Targeted re-scan ─────────────────────────────────────────────────────────

@celery_app.task(bind=True, name="tasks.run_targeted_rescan")
def run_targeted_rescan(self, finding_id: str):
    """
    Scoped re-scan triggered after a fix PR merges.
    Only runs the relevant module against the specific endpoint.
    Requires Dev 1 to support SHADOWNET_SCOPE_* env vars.
    """
    _run_async(_run_targeted_rescan_async(uuid.UUID(finding_id)))


async def _run_targeted_rescan_async(finding_id: uuid.UUID):
    import asyncio
    from core.database import AsyncSessionLocal
    from core.models import Finding, Scan, ScanStatus
    from sqlalchemy.orm import selectinload

    await asyncio.sleep(settings.RESCAN_DELAY_SECONDS)

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(Finding)
            .where(Finding.id == finding_id)
            .options(selectinload(Finding.scan).selectinload(Scan.target))
        )
        finding = result.scalar_one()
        target = finding.scan.target

        # Create a scoped scan
        rescan = Scan(
            target_id=target.id,
            triggered_by="rescan",
            triggered_by_finding_id=finding_id,
            scope_endpoint=finding.endpoint,
            scope_modules=[finding.vuln_type.value],
            scope_payload_hint=finding.payload,
            status=ScanStatus.PENDING,
        )
        db.add(rescan)
        await db.flush()
        finding.last_rescan_id = rescan.id
        await db.commit()

    run_scan.delay(str(rescan.id))
    logger.info(f"[task] Targeted re-scan {rescan.id} queued for finding {finding_id}")


# ─── Fix PR creation ──────────────────────────────────────────────────────────

@celery_app.task(bind=True, name="tasks.create_fix_pr", max_retries=2)
def create_fix_pr_task(
    self,
    finding_id: str,
    github_repo: str,
    base_branch: str,
    report_url: Optional[str] = None,
):
    _run_async(_create_fix_pr_async(
        uuid.UUID(finding_id), github_repo, base_branch, report_url
    ))


async def _create_fix_pr_async(
    finding_id: uuid.UUID,
    github_repo: str,
    base_branch: str,
    report_url: Optional[str],
):
    from core.database import AsyncSessionLocal
    from findings.repository import FindingRepository
    from github.pr_generator import get_pr_generator

    async with AsyncSessionLocal() as db:
        repo = FindingRepository(db)
        finding = await repo.get(finding_id)
        if not finding:
            return

        try:
            gen = get_pr_generator()
            pr_url, pr_number, branch = gen.create_fix_pr(
                finding, github_repo, base_branch, report_url
            )
            await repo.set_pr(finding_id, pr_url, pr_number, branch)
            await db.commit()
            logger.info(f"[task] Fix PR #{pr_number} created for finding {finding_id}")
        except Exception as e:
            logger.error(f"[task] Failed to create PR for {finding_id}: {e}")
            raise


# ─── PR merge polling ────────────────────────────────────────────────────────

@celery_app.task(name="tasks.check_pr_merges")
def check_pr_merges():
    """
    Periodic task (runs every 10 min via Celery Beat).
    Checks all open fix PRs. If merged, triggers a re-scan.
    """
    _run_async(_check_pr_merges_async())


async def _check_pr_merges_async():
    from core.database import AsyncSessionLocal
    from core.models import Finding, FindingStatus, Scan
    from github.pr_generator import get_pr_generator
    from sqlalchemy.orm import selectinload

    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(Finding)
            .where(
                Finding.fix_pr_number.isnot(None),
                Finding.status.not_in([FindingStatus.FIXED, FindingStatus.FALSE_POSITIVE]),
            )
            .options(selectinload(Finding.scan).selectinload(Scan.target))
        )
        findings = list(result.scalars().all())

    for finding in findings:
        try:
            gen = get_pr_generator()
            github_repo = finding.scan.target.github_repo
            if not github_repo:
                continue
            if gen.pr_is_merged(github_repo, finding.fix_pr_number):
                logger.info(f"[task] PR #{finding.fix_pr_number} merged for finding {finding.id}")
                async with AsyncSessionLocal() as db:
                    from findings.repository import FindingRepository
                    repo = FindingRepository(db)
                    await repo.mark_fixed(finding.id)
                    await db.commit()
                if settings.AUTO_RESCAN_ON_FIX:
                    run_targeted_rescan.delay(str(finding.id))
        except Exception as e:
            logger.warning(f"[task] PR merge check failed for finding {finding.id}: {e}")


# ─── Celery Beat schedule ────────────────────────────────────────────────────

from celery.schedules import crontab

celery_app.conf.beat_schedule = {
    "check-pr-merges-every-10min": {
        "task": "tasks.check_pr_merges",
        "schedule": crontab(minute="*/10"),
    },
    "run-scheduled-scans": {
        "task": "tasks.run_scheduled_scans",
        "schedule": crontab(minute="*"),   # fires every minute, checks cron expressions internally
    },
}


@celery_app.task(name="tasks.run_scheduled_scans")
def run_scheduled_scans():
    _run_async(_run_scheduled_scans_async())


async def _run_scheduled_scans_async():
    from core.database import AsyncSessionLocal
    from core.models import Scan, ScanStatus, ScanSchedule, Target
    from croniter import croniter

    now = datetime.utcnow()
    async with AsyncSessionLocal() as db:
        result = await db.execute(
            select(ScanSchedule)
            .where(ScanSchedule.enabled == True)
            .options(selectinload(ScanSchedule.target) if hasattr(ScanSchedule, "target") else lambda q: q)
        )
        schedules = list(result.scalars().all())

    for schedule in schedules:
        try:
            cron = croniter(schedule.cron_expr, schedule.last_run_at or datetime(2000, 1, 1))
            next_run = cron.get_next(datetime)
            if next_run <= now:
                async with AsyncSessionLocal() as db:
                    scan = Scan(
                        target_id=schedule.target_id,
                        triggered_by="schedule",
                        status=ScanStatus.PENDING,
                    )
                    db.add(scan)
                    schedule.last_run_at = now
                    await db.flush()
                    schedule.last_scan_id = scan.id
                    await db.commit()
                    run_scan.delay(str(scan.id))
                    logger.info(f"[scheduler] Triggered scan for target {schedule.target_id}")
        except Exception as e:
            logger.warning(f"[scheduler] Failed to trigger scheduled scan: {e}")
