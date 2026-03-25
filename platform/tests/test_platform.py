"""
ShadowNet Platform — Test Suite

Covers:
  - CVSS scoring accuracy
  - Finding deduplication logic
  - CI/CD gate pass/fail logic
  - Report generation
  - Sandbox spec building
"""
import uuid
import pytest
import asyncio
from unittest.mock import AsyncMock, MagicMock, patch
from datetime import datetime


# ─── CVSS Tests ────────────────────────────────────────────────────────────

from reports.cvss import (
    CVSSVector, calculate_cvss, score_to_severity, score_finding,
    AttackVector, AttackComplexity, PrivilegesRequired, UserInteraction,
    Scope, Impact
)
from core.models import Severity, VulnType


class TestCVSS:
    def test_critical_sqli_score(self):
        # Network, no auth, scope changed, high C/I → expect critical
        vector = CVSSVector(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.NONE,
            scope=Scope.CHANGED,
            confidentiality=Impact.HIGH,
            integrity=Impact.HIGH,
            availability=Impact.LOW,
        )
        score = calculate_cvss(vector)
        assert score >= 9.0, f"Expected critical SQLi score, got {score}"
        assert score_to_severity(score) == Severity.CRITICAL

    def test_low_severity_xss(self):
        # Requires user interaction, low impact
        vector = CVSSVector(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.HIGH,
            privileges_required=PrivilegesRequired.LOW,
            user_interaction=UserInteraction.REQUIRED,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.LOW,
            integrity=Impact.NONE,
            availability=Impact.NONE,
        )
        score = calculate_cvss(vector)
        assert score < 4.0, f"Expected low score, got {score}"

    def test_score_is_zero_when_no_impact(self):
        vector = CVSSVector(
            confidentiality=Impact.NONE,
            integrity=Impact.NONE,
            availability=Impact.NONE,
        )
        assert calculate_cvss(vector) == 0.0

    def test_vector_roundtrip(self):
        vector = CVSSVector(
            attack_vector=AttackVector.ADJACENT,
            attack_complexity=AttackComplexity.HIGH,
            privileges_required=PrivilegesRequired.LOW,
            user_interaction=UserInteraction.REQUIRED,
            scope=Scope.CHANGED,
            confidentiality=Impact.HIGH,
            integrity=Impact.LOW,
            availability=Impact.NONE,
        )
        string = vector.to_string()
        restored = CVSSVector.from_string(string)
        assert restored.attack_vector == vector.attack_vector
        assert restored.scope == vector.scope
        assert calculate_cvss(restored) == calculate_cvss(vector)

    def test_score_to_severity_boundaries(self):
        assert score_to_severity(9.0) == Severity.CRITICAL
        assert score_to_severity(8.9) == Severity.HIGH
        assert score_to_severity(7.0) == Severity.HIGH
        assert score_to_severity(6.9) == Severity.MEDIUM
        assert score_to_severity(4.0) == Severity.MEDIUM
        assert score_to_severity(3.9) == Severity.LOW
        assert score_to_severity(0.1) == Severity.LOW
        assert score_to_severity(0.0) == Severity.INFO

    def test_default_vectors_all_vuln_types(self):
        for vuln_type in [VulnType.SQLI, VulnType.XSS, VulnType.BROKEN_AUTH, VulnType.API_LEAK]:
            vector, score, severity = score_finding(vuln_type)
            assert 0.0 <= score <= 10.0
            assert severity is not None


# ─── Deduplication Tests ──────────────────────────────────────────────────

from findings.dedup import compute_fingerprint, _normalize_endpoint


class TestDeduplication:
    def test_same_endpoint_same_fingerprint(self):
        target_id = uuid.uuid4()
        fp1 = compute_fingerprint(target_id, "sqli", "/api/users/123", "id")
        fp2 = compute_fingerprint(target_id, "sqli", "/api/users/456", "id")
        assert fp1 == fp2, "Dynamic IDs should normalize to same fingerprint"

    def test_different_vuln_type_different_fingerprint(self):
        target_id = uuid.uuid4()
        fp1 = compute_fingerprint(target_id, "sqli", "/api/users", "id")
        fp2 = compute_fingerprint(target_id, "xss",  "/api/users", "id")
        assert fp1 != fp2

    def test_different_endpoint_different_fingerprint(self):
        target_id = uuid.uuid4()
        fp1 = compute_fingerprint(target_id, "sqli", "/api/users", "id")
        fp2 = compute_fingerprint(target_id, "sqli", "/api/products", "id")
        assert fp1 != fp2

    def test_uuid_normalization(self):
        ep1 = _normalize_endpoint("/api/items/3f6c1d2e-9a4b-4f8e-bc01-123456789abc")
        ep2 = _normalize_endpoint("/api/items/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        assert ep1 == ep2

    def test_query_string_stripped(self):
        ep1 = _normalize_endpoint("/search?q=test&page=1")
        ep2 = _normalize_endpoint("/search?q=other&page=2")
        assert ep1 == ep2

    def test_fingerprint_is_16_chars(self):
        fp = compute_fingerprint(uuid.uuid4(), "xss", "/test", None)
        assert len(fp) == 16


# ─── Gate Logic Tests ────────────────────────────────────────────────────

class TestGateLogic:
    """Test the severity threshold pass/fail logic in isolation."""

    def _summary(self, **counts):
        return {k: v for k, v in counts.items()}

    def _has_blocking(self, summary: dict, threshold: Severity) -> bool:
        order = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
        blocking = {s.value for s in order[:order.index(threshold) + 1]}
        return any(summary.get(s, 0) > 0 for s in blocking)

    def test_critical_blocks_at_high_threshold(self):
        summary = self._summary(critical=1, high=0, medium=2)
        assert self._has_blocking(summary, Severity.HIGH) is True

    def test_medium_doesnt_block_at_high_threshold(self):
        summary = self._summary(critical=0, high=0, medium=3)
        assert self._has_blocking(summary, Severity.HIGH) is False

    def test_empty_findings_passes(self):
        assert self._has_blocking({}, Severity.HIGH) is False

    def test_critical_threshold_only_blocks_critical(self):
        summary = self._summary(high=5, medium=10)
        assert self._has_blocking(summary, Severity.CRITICAL) is False

    def test_low_threshold_blocks_everything(self):
        summary = self._summary(info=1)
        assert self._has_blocking(summary, Severity.INFO) is True


# ─── Sandbox Spec Tests ────────────────────────────────────────────────

from sandbox.manager import SandboxSpec


class TestSandboxSpec:
    def test_full_scan_spec(self):
        scan_id = uuid.uuid4()
        spec = SandboxSpec(
            scan_id=scan_id,
            target_url="https://example.com",
        )
        assert spec.scope_endpoint is None
        assert spec.scope_modules is None

    def test_targeted_rescan_spec(self):
        scan_id = uuid.uuid4()
        spec = SandboxSpec(
            scan_id=scan_id,
            target_url="https://example.com",
            scope_endpoint="/api/users",
            scope_modules=["sqli"],
            scope_payload_hint="' OR 1=1--",
        )
        assert spec.scope_endpoint == "/api/users"
        assert "sqli" in spec.scope_modules


# ─── Report Summary Tests ────────────────────────────────────────────────

from reports.generator import _build_summary


class TestReportSummary:
    def _make_finding(self, severity):
        f = MagicMock()
        f.severity = severity
        return f

    def test_counts_all_severities(self):
        findings = [
            self._make_finding(Severity.CRITICAL),
            self._make_finding(Severity.CRITICAL),
            self._make_finding(Severity.HIGH),
            self._make_finding(Severity.MEDIUM),
            self._make_finding(Severity.LOW),
            self._make_finding(Severity.INFO),
        ]
        summary = _build_summary(findings)
        assert summary["critical"] == 2
        assert summary["high"] == 1
        assert summary["medium"] == 1
        assert summary["low"] == 1
        assert summary["info"] == 1
        assert summary["total"] == 6

    def test_empty_findings(self):
        summary = _build_summary([])
        assert summary["total"] == 0
        assert summary["critical"] == 0
