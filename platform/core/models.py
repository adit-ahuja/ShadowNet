import uuid
from datetime import datetime
from typing import Optional
from sqlalchemy import (
    String, Text, Float, Integer, Boolean, DateTime,
    ForeignKey, Enum as SAEnum, JSON, UniqueConstraint, Index
)
from sqlalchemy.orm import Mapped, mapped_column, relationship
from sqlalchemy.dialects.postgresql import UUID
import enum

from core.database import Base


class ScanStatus(str, enum.Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    CANCELLED = "cancelled"


class FindingStatus(str, enum.Enum):
    NEW = "new"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    FIXED = "fixed"
    ACCEPTED_RISK = "accepted_risk"
    REOPENED = "reopened"


class Severity(str, enum.Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class VulnType(str, enum.Enum):
    SQLI = "sqli"
    XSS = "xss"
    BROKEN_AUTH = "broken_auth"
    API_LEAK = "api_leak"
    IDOR = "idor"
    SSRF = "ssrf"
    XXE = "xxe"
    SSTI = "ssti"
    PATH_TRAVERSAL = "path_traversal"
    OPEN_REDIRECT = "open_redirect"
    CSRF = "csrf"
    OTHER = "other"


class Target(Base):
    __tablename__ = "targets"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    url: Mapped[str] = mapped_column(String(2048), nullable=False, unique=True)
    name: Mapped[Optional[str]] = mapped_column(String(255))
    github_repo: Mapped[Optional[str]] = mapped_column(String(512))   # org/repo
    github_branch: Mapped[Optional[str]] = mapped_column(String(255), default="main")
    schedule_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    schedule_cron: Mapped[Optional[str]] = mapped_column(String(64))
    fail_on_severity: Mapped[str] = mapped_column(String(16), default="high")
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    scans: Mapped[list["Scan"]] = relationship("Scan", back_populates="target", cascade="all, delete-orphan")
    webhook_subscriptions: Mapped[list["WebhookSubscription"]] = relationship(
        "WebhookSubscription", back_populates="target", cascade="all, delete-orphan"
    )


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"))
    status: Mapped[ScanStatus] = mapped_column(SAEnum(ScanStatus), default=ScanStatus.PENDING)
    triggered_by: Mapped[Optional[str]] = mapped_column(String(64))   # "ci", "schedule", "api", "rescan"
    triggered_by_finding_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        ForeignKey("findings.id", ondelete="SET NULL"), nullable=True
    )
    # Scoped scan params (for targeted re-scans)
    scope_endpoint: Mapped[Optional[str]] = mapped_column(String(2048))
    scope_modules: Mapped[Optional[list]] = mapped_column(JSON)        # e.g. ["sqli", "xss"]
    scope_payload_hint: Mapped[Optional[str]] = mapped_column(Text)

    # Container info
    container_id: Mapped[Optional[str]] = mapped_column(String(128))
    sandbox_network: Mapped[Optional[str]] = mapped_column(String(128))

    # Cost / metrics
    duration_seconds: Mapped[Optional[int]] = mapped_column(Integer)
    http_requests_fired: Mapped[Optional[int]] = mapped_column(Integer)
    modules_run: Mapped[Optional[list]] = mapped_column(JSON)
    cpu_seconds: Mapped[Optional[float]] = mapped_column(Float)
    memory_peak_mb: Mapped[Optional[float]] = mapped_column(Float)

    # CI context
    git_commit_sha: Mapped[Optional[str]] = mapped_column(String(64))
    git_branch: Mapped[Optional[str]] = mapped_column(String(255))
    ci_run_id: Mapped[Optional[str]] = mapped_column(String(128))

    started_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    completed_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    error_message: Mapped[Optional[str]] = mapped_column(Text)

    target: Mapped["Target"] = relationship("Target", back_populates="scans")
    findings: Mapped[list["Finding"]] = relationship("Finding", back_populates="scan")
    report: Mapped[Optional["Report"]] = relationship("Report", back_populates="scan", uselist=False)

    __table_args__ = (
        Index("ix_scans_target_created", "target_id", "created_at"),
        Index("ix_scans_status", "status"),
    )


class Finding(Base):
    """
    A single confirmed vulnerability.
    Shared contract with Dev 1 — they write these rows, we read them.
    """
    __tablename__ = "findings"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"))

    # Core vulnerability data (written by Dev 1's agent)
    vuln_type: Mapped[VulnType] = mapped_column(SAEnum(VulnType))
    title: Mapped[str] = mapped_column(String(512))
    endpoint: Mapped[str] = mapped_column(String(2048))
    http_method: Mapped[Optional[str]] = mapped_column(String(16))
    parameter: Mapped[Optional[str]] = mapped_column(String(512))
    payload: Mapped[Optional[str]] = mapped_column(Text)
    evidence: Mapped[Optional[str]] = mapped_column(Text)        # raw HTTP response snippet
    description: Mapped[Optional[str]] = mapped_column(Text)
    suggested_fix: Mapped[Optional[str]] = mapped_column(Text)
    confidence: Mapped[float] = mapped_column(Float, default=1.0)  # 0.0 – 1.0

    # CVSS v3.1 vector components (computed by us)
    cvss_vector: Mapped[Optional[str]] = mapped_column(String(128))   # AV:N/AC:L/...
    cvss_score: Mapped[Optional[float]] = mapped_column(Float)
    severity: Mapped[Optional[Severity]] = mapped_column(SAEnum(Severity))

    # Lifecycle
    status: Mapped[FindingStatus] = mapped_column(SAEnum(FindingStatus), default=FindingStatus.NEW)
    fingerprint: Mapped[Optional[str]] = mapped_column(String(64))   # SHA-256 for dedup
    first_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
    recurrence_count: Mapped[int] = mapped_column(Integer, default=1)
    fixed_at: Mapped[Optional[datetime]] = mapped_column(DateTime)

    # Fix PR
    fix_pr_url: Mapped[Optional[str]] = mapped_column(String(1024))
    fix_pr_number: Mapped[Optional[int]] = mapped_column(Integer)
    fix_branch: Mapped[Optional[str]] = mapped_column(String(255))

    # Re-scan
    last_rescan_id: Mapped[Optional[uuid.UUID]] = mapped_column(
        ForeignKey("scans.id", ondelete="SET NULL"), nullable=True
    )

    scan: Mapped["Scan"] = relationship("Scan", back_populates="findings", foreign_keys=[scan_id])

    __table_args__ = (
        Index("ix_findings_fingerprint", "fingerprint"),
        Index("ix_findings_status", "status"),
        Index("ix_findings_severity", "severity"),
        Index("ix_findings_scan_id", "scan_id"),
    )


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    scan_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), unique=True)
    markdown_path: Mapped[Optional[str]] = mapped_column(String(1024))
    pdf_path: Mapped[Optional[str]] = mapped_column(String(1024))
    summary: Mapped[Optional[dict]] = mapped_column(JSON)    # counts by severity, etc.
    generated_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    scan: Mapped["Scan"] = relationship("Scan", back_populates="report")


class WebhookSubscription(Base):
    __tablename__ = "webhook_subscriptions"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"))
    url: Mapped[str] = mapped_column(String(2048))
    provider: Mapped[str] = mapped_column(String(32))  # slack | pagerduty | jira | generic
    min_severity: Mapped[str] = mapped_column(String(16), default="high")
    secret: Mapped[Optional[str]] = mapped_column(String(256))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)

    target: Mapped["Target"] = relationship("Target", back_populates="webhook_subscriptions")

    __table_args__ = (
        UniqueConstraint("target_id", "url", name="uq_webhook_target_url"),
    )


class ScanSchedule(Base):
    __tablename__ = "scan_schedules"

    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    target_id: Mapped[uuid.UUID] = mapped_column(ForeignKey("targets.id", ondelete="CASCADE"), unique=True)
    cron_expr: Mapped[str] = mapped_column(String(64))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    last_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    next_run_at: Mapped[Optional[datetime]] = mapped_column(DateTime)
    last_scan_id: Mapped[Optional[uuid.UUID]] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=datetime.utcnow)
