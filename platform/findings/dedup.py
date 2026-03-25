"""
Finding Deduplication Engine

Fingerprints each finding using a normalized hash of:
  (target_id, vuln_type, endpoint, parameter)

On each new finding from Dev 1:
  - If fingerprint exists → increment recurrence_count, update last_seen_at
  - If fingerprint is new → insert as a fresh finding
"""
import hashlib
import re
import uuid
from typing import Optional

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from core.models import Finding, FindingStatus


def _normalize_endpoint(endpoint: str) -> str:
    """
    Strip dynamic path segments so /users/123 and /users/456
    fingerprint to the same bucket.
    """
    # Replace UUIDs
    endpoint = re.sub(
        r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
        "{uuid}",
        endpoint,
        flags=re.IGNORECASE,
    )
    # Replace pure-integer segments
    endpoint = re.sub(r"/\d+(?=/|$)", "/{id}", endpoint)
    # Strip query string
    endpoint = endpoint.split("?")[0]
    return endpoint.lower().rstrip("/")


def compute_fingerprint(
    target_id: uuid.UUID,
    vuln_type: str,
    endpoint: str,
    parameter: Optional[str],
) -> str:
    """Return a 16-char hex fingerprint for a finding."""
    normalized = "|".join([
        str(target_id),
        vuln_type.lower(),
        _normalize_endpoint(endpoint),
        (parameter or "").lower(),
    ])
    return hashlib.sha256(normalized.encode()).hexdigest()[:16]


async def dedup_finding(
    db: AsyncSession,
    target_id: uuid.UUID,
    new_finding: Finding,
) -> tuple[Finding, bool]:
    """
    Check if a finding with the same fingerprint already exists.

    Returns:
        (finding, is_new): the canonical Finding row and whether it's brand new.

    If a duplicate is found:
      - Updates last_seen_at, recurrence_count, last_rescan_id
      - If the finding was previously FIXED, marks it REOPENED
    """
    fingerprint = compute_fingerprint(
        target_id=target_id,
        vuln_type=new_finding.vuln_type.value,
        endpoint=new_finding.endpoint,
        parameter=new_finding.parameter,
    )
    new_finding.fingerprint = fingerprint

    result = await db.execute(
        select(Finding).where(Finding.fingerprint == fingerprint)
    )
    existing = result.scalar_one_or_none()

    if existing is None:
        return new_finding, True   # caller should db.add(new_finding)

    # Duplicate found — update the existing record
    from datetime import datetime
    existing.last_seen_at = datetime.utcnow()
    existing.recurrence_count += 1

    # If a previous scan fixed it but it's back → reopen
    if existing.status == FindingStatus.FIXED:
        existing.status = FindingStatus.REOPENED
        existing.fixed_at = None

    # Carry forward latest evidence
    if new_finding.evidence:
        existing.evidence = new_finding.evidence
    if new_finding.payload:
        existing.payload = new_finding.payload
    if new_finding.suggested_fix:
        existing.suggested_fix = new_finding.suggested_fix

    return existing, False
