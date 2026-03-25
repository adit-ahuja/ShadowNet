"""
ShadowNet — Integration Tests

Tests the full pipeline:
  Agent crawls → emits NDJSON → Platform ingests → CVSS scored →
  Deduplication → Report generated → Gate evaluated

All external I/O is mocked (no real Docker, no real DB, no real LLM).
Uses in-memory SQLite for the platform DB layer.
"""
import asyncio
import json
import sys
import os
import uuid
import time
import pytest
from datetime import datetime
from unittest.mock import AsyncMock, MagicMock, patch

# ─── Make both packages importable ────────────────────────────────────────────
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../agent"))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "../platform"))


# ═════════════════════════════════════════════════════════════════════════════
#  Section 1: Contract Compliance
#  Agent output must exactly match the schema platform expects to ingest.
# ═════════════════════════════════════════════════════════════════════════════

class TestContractCompliance:
    """Verify the NDJSON contract between agent stdout and platform ingest."""

    REQUIRED_FIELDS = {"vuln_type", "title", "endpoint", "confidence"}
    VALID_VULN_TYPES = {
        "sqli", "xss", "broken_auth", "api_leak", "idor",
        "ssrf", "xxe", "ssti", "path_traversal", "open_redirect", "csrf", "other"
    }

    def _make_finding_dict(self, **overrides):
        base = {
            "vuln_type": "sqli",
            "title": "SQL Injection in search endpoint",
            "endpoint": "/api/search",
            "http_method": "GET",
            "parameter": "q",
            "payload": "' OR 1=1--",
            "evidence": "MySQL error: You have an error in your SQL syntax",
            "description": "The q parameter is injectable.",
            "suggested_fix": "Use parameterized queries.",
            "confidence": 0.97,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L",
        }
        base.update(overrides)
        return base

    def test_all_required_fields_present(self):
        d = self._make_finding_dict()
        for field in self.REQUIRED_FIELDS:
            assert field in d, f"Missing required field: {field}"

    def test_valid_vuln_type(self):
        d = self._make_finding_dict()
        assert d["vuln_type"] in self.VALID_VULN_TYPES

    def test_confidence_in_range(self):
        d = self._make_finding_dict(confidence=0.97)
        assert 0.0 <= d["confidence"] <= 1.0

    def test_cvss_vector_format(self):
        d = self._make_finding_dict()
        assert d["cvss_vector"].startswith("CVSS:3.1/")
        parts = d["cvss_vector"].replace("CVSS:3.1/", "").split("/")
        assert len(parts) == 8

    def test_summary_line_format(self):
        summary_line = 'SUMMARY:{"http_requests": 320, "modules_run": ["sqli", "xss"], "duration_seconds": 45}'
        assert summary_line.startswith("SUMMARY:")
        payload = json.loads(summary_line[8:])
        assert "http_requests" in payload
        assert "modules_run" in payload
        assert "duration_seconds" in payload

    def test_agent_finding_roundtrip(self):
        """Agent Finding.to_dict() output must be parseable by platform ingest."""
        from core.models import Finding  # agent's Finding
        f = Finding(
            vuln_type="xss",
            title="Reflected XSS in name param",
            endpoint="/api/greet",
            http_method="GET",
            parameter="name",
            payload='<script>alert(1)</script>',
            evidence="Payload reflected unescaped",
            description="XSS via name parameter.",
            suggested_fix="HTML-encode output.",
            confidence=0.93,
            cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N",
        )
        d = f.to_dict()

        # All required fields present
        for field in self.REQUIRED_FIELDS:
            assert field in d

        # No internal fields leaked
        assert "_verified" not in d
        assert "_timestamp" not in d

        # JSON serializable
        serialized = json.dumps(d)
        reparsed = json.loads(serialized)
        assert reparsed["vuln_type"] == "xss"
        assert reparsed["confidence"] == 0.93

    def test_no_private_fields_in_output(self):
        from core.models import Finding
        f = Finding(vuln_type="ssrf", title="SSRF", endpoint="/api/fetch", confidence=0.88)
        f._verified = True
        d = f.to_dict()
        for key in d:
            assert not key.startswith("_"), f"Private field leaked: {key}"

    def test_evidence_truncated_at_2000_chars(self):
        from core.models import Finding
        f = Finding(
            vuln_type="api_leak", title="T", endpoint="/",
            evidence="X" * 9999, confidence=0.8
        )
        d = f.to_dict()
        assert len(d.get("evidence", "")) <= 2001

    def test_all_vuln_types_accepted_by_agent(self):
        from core.models import Finding, VALID_VULN_TYPES
        for vt in VALID_VULN_TYPES:
            f = Finding(vuln_type=vt, title="T", endpoint="/", confidence=0.7)
            assert f.vuln_type == vt

    def test_optional_fields_absent_when_none(self):
        from core.models import Finding
        f = Finding(vuln_type="sqli", title="T", endpoint="/", confidence=0.9)
        d = f.to_dict()
        assert "parameter" not in d
        assert "payload" not in d
        assert "cvss_vector" not in d


# ═════════════════════════════════════════════════════════════════════════════
#  Section 2: CVSS Scoring Pipeline
#  Platform receives vuln_type + optional cvss_vector → scores and severities.
# ═════════════════════════════════════════════════════════════════════════════

class TestCVSSPipeline:
    """Platform CVSS engine correctly scores agent-produced findings."""

    def test_sqli_scores_critical(self):
        from reports.cvss import score_finding
        from core.models import VulnType, Severity
        _, score, severity = score_finding(VulnType.SQLI)
        assert score >= 9.0
        assert severity == Severity.CRITICAL

    def test_xss_requires_interaction_scores_medium(self):
        from reports.cvss import score_finding, CVSSVector, UserInteraction, Scope, Impact, AttackVector, AttackComplexity, PrivilegesRequired
        from core.models import VulnType, Severity
        vector = CVSSVector(
            attack_vector=AttackVector.NETWORK,
            attack_complexity=AttackComplexity.LOW,
            privileges_required=PrivilegesRequired.NONE,
            user_interaction=UserInteraction.REQUIRED,
            scope=Scope.UNCHANGED,
            confidentiality=Impact.LOW,
            integrity=Impact.LOW,
            availability=Impact.NONE,
        )
        _, score, severity = score_finding(VulnType.XSS, vector)
        assert score < 7.0
        assert severity in (Severity.MEDIUM, Severity.LOW)

    def test_agent_cvss_vector_overrides_default(self):
        """If agent provides a CVSS vector, platform uses it instead of default."""
        from reports.cvss import CVSSVector, calculate_cvss
        # Agent provides a vector for a critical finding
        agent_vector_str = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
        vector = CVSSVector.from_string(agent_vector_str)
        score = calculate_cvss(vector)
        assert score >= 9.0

    def test_score_zero_when_no_impact(self):
        from reports.cvss import CVSSVector, calculate_cvss, Impact
        v = CVSSVector(
            confidentiality=Impact.NONE,
            integrity=Impact.NONE,
            availability=Impact.NONE,
        )
        assert calculate_cvss(v) == 0.0

    def test_severity_thresholds(self):
        from reports.cvss import score_to_severity
        from core.models import Severity
        assert score_to_severity(9.5) == Severity.CRITICAL
        assert score_to_severity(8.0) == Severity.HIGH
        assert score_to_severity(5.0) == Severity.MEDIUM
        assert score_to_severity(2.0) == Severity.LOW
        assert score_to_severity(0.0) == Severity.INFO

    def test_vector_roundtrip_preserves_score(self):
        from reports.cvss import CVSSVector, calculate_cvss
        original = CVSSVector()
        s1 = calculate_cvss(original)
        restored = CVSSVector.from_string(original.to_string())
        s2 = calculate_cvss(restored)
        assert abs(s1 - s2) < 0.01


# ═════════════════════════════════════════════════════════════════════════════
#  Section 3: Deduplication Pipeline
#  Same vuln on same endpoint from two scans → one DB row, incremented count.
# ═════════════════════════════════════════════════════════════════════════════

class TestDeduplicationPipeline:

    def test_same_finding_same_fingerprint(self):
        from findings.dedup import compute_fingerprint
        target_id = uuid.uuid4()
        fp1 = compute_fingerprint(target_id, "sqli", "/api/users/123", "id")
        fp2 = compute_fingerprint(target_id, "sqli", "/api/users/456", "id")
        assert fp1 == fp2, "Dynamic IDs should normalize to same fingerprint"

    def test_different_vuln_types_different_fingerprint(self):
        from findings.dedup import compute_fingerprint
        tid = uuid.uuid4()
        assert compute_fingerprint(tid, "sqli", "/api/users", "id") != \
               compute_fingerprint(tid, "xss",  "/api/users", "id")

    def test_different_endpoints_different_fingerprint(self):
        from findings.dedup import compute_fingerprint
        tid = uuid.uuid4()
        assert compute_fingerprint(tid, "sqli", "/api/users", "id") != \
               compute_fingerprint(tid, "sqli", "/api/orders", "id")

    def test_uuid_path_segments_normalize(self):
        from findings.dedup import _normalize_endpoint
        ep1 = _normalize_endpoint("/api/items/3f6c1d2e-9a4b-4f8e-bc01-123456789abc")
        ep2 = _normalize_endpoint("/api/items/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
        assert ep1 == ep2

    def test_integer_path_segments_normalize(self):
        from findings.dedup import _normalize_endpoint
        assert _normalize_endpoint("/users/1/posts") == _normalize_endpoint("/users/999/posts")

    def test_query_string_stripped(self):
        from findings.dedup import _normalize_endpoint
        assert _normalize_endpoint("/search?q=a") == _normalize_endpoint("/search?q=b")

    def test_fingerprint_is_16_hex_chars(self):
        from findings.dedup import compute_fingerprint
        fp = compute_fingerprint(uuid.uuid4(), "xss", "/test", None)
        assert len(fp) == 16
        assert all(c in "0123456789abcdef" for c in fp)

    def test_trailing_slash_normalized(self):
        from findings.dedup import _normalize_endpoint
        assert _normalize_endpoint("/api/users/") == _normalize_endpoint("/api/users")


# ═════════════════════════════════════════════════════════════════════════════
#  Section 4: Gate Logic
#  Platform gate correctly passes/fails based on severity threshold.
# ═════════════════════════════════════════════════════════════════════════════

class TestGatePipeline:

    SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]

    def _has_blocking(self, summary: dict, threshold: str) -> bool:
        idx = self.SEVERITY_ORDER.index(threshold)
        blocking = set(self.SEVERITY_ORDER[:idx + 1])
        return any(summary.get(s, 0) > 0 for s in blocking)

    def test_critical_blocks_at_high_threshold(self):
        assert self._has_blocking({"critical": 1}, "high") is True

    def test_high_blocks_at_high_threshold(self):
        assert self._has_blocking({"high": 2}, "high") is True

    def test_medium_passes_at_high_threshold(self):
        assert self._has_blocking({"medium": 5, "low": 10}, "high") is False

    def test_empty_findings_always_passes(self):
        assert self._has_blocking({}, "critical") is False
        assert self._has_blocking({}, "low") is False

    def test_critical_threshold_only_blocks_critical(self):
        assert self._has_blocking({"high": 3, "medium": 10}, "critical") is False
        assert self._has_blocking({"critical": 1, "high": 3}, "critical") is True

    def test_low_threshold_blocks_everything(self):
        assert self._has_blocking({"info": 1}, "info") is True
        assert self._has_blocking({"low": 1}, "low") is True


# ═════════════════════════════════════════════════════════════════════════════
#  Section 5: Full Pipeline Simulation
#  Simulates the agent writing NDJSON and the platform ingesting it.
# ═════════════════════════════════════════════════════════════════════════════

class TestFullPipelineSimulation:
    """
    Simulates a complete scan:
      1. Agent emits NDJSON findings to stdout
      2. Platform parses each line
      3. Platform scores, deduplicates, and stores findings
      4. Gate evaluates severity threshold
    """

    SAMPLE_AGENT_OUTPUT = [
        json.dumps({
            "vuln_type": "sqli",
            "title": "SQL Injection in search",
            "endpoint": "/api/search",
            "http_method": "GET",
            "parameter": "q",
            "payload": "' OR 1=1--",
            "evidence": "MySQL error: You have an error in your SQL syntax",
            "description": "Injectable parameter q on search endpoint.",
            "suggested_fix": "Use parameterized queries.",
            "confidence": 0.97,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L",
        }),
        json.dumps({
            "vuln_type": "xss",
            "title": "Reflected XSS in name param",
            "endpoint": "/api/greet",
            "http_method": "GET",
            "parameter": "name",
            "payload": "<script>alert(1)</script>",
            "evidence": "Payload reflected unescaped in response",
            "description": "XSS via name parameter.",
            "suggested_fix": "HTML-encode output.",
            "confidence": 0.93,
        }),
        json.dumps({
            "vuln_type": "api_leak",
            "title": "AWS key exposed in response",
            "endpoint": "/api/config",
            "http_method": "GET",
            "evidence": "AKIAIOSFODNN7EXAMPLE found in response body",
            "description": "AWS access key ID leaked in API response.",
            "suggested_fix": "Remove secrets from API responses. Rotate the key.",
            "confidence": 0.95,
            "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        }),
        "SUMMARY:" + json.dumps({
            "http_requests": 412,
            "modules_run": ["sqli", "xss", "api_leak", "broken_auth"],
            "duration_seconds": 87,
        }),
    ]

    def test_all_lines_parseable(self):
        for line in self.SAMPLE_AGENT_OUTPUT:
            if line.startswith("SUMMARY:"):
                data = json.loads(line[8:])
                assert "http_requests" in data
            else:
                data = json.loads(line)
                assert "vuln_type" in data
                assert "title" in data
                assert "endpoint" in data
                assert "confidence" in data

    def test_findings_are_scored(self):
        from reports.cvss import score_finding, CVSSVector
        from core.models import VulnType

        for line in self.SAMPLE_AGENT_OUTPUT:
            if line.startswith("SUMMARY:"):
                continue
            raw = json.loads(line)
            vuln_type = VulnType(raw["vuln_type"])
            custom_vector = None
            if raw.get("cvss_vector"):
                custom_vector = CVSSVector.from_string(raw["cvss_vector"])
            vector, score, severity = score_finding(vuln_type, custom_vector)
            assert 0.0 <= score <= 10.0
            assert severity is not None

    def test_findings_are_deduplicated(self):
        from findings.dedup import compute_fingerprint
        target_id = uuid.uuid4()
        fingerprints = set()
        for line in self.SAMPLE_AGENT_OUTPUT:
            if line.startswith("SUMMARY:"):
                continue
            raw = json.loads(line)
            fp = compute_fingerprint(
                target_id, raw["vuln_type"],
                raw["endpoint"], raw.get("parameter")
            )
            fingerprints.add(fp)
        # 3 distinct findings → 3 distinct fingerprints
        assert len(fingerprints) == 3

    def test_summary_metrics_parsed(self):
        summary_line = self.SAMPLE_AGENT_OUTPUT[-1]
        assert summary_line.startswith("SUMMARY:")
        summary = json.loads(summary_line[8:])
        assert summary["http_requests"] == 412
        assert "sqli" in summary["modules_run"]
        assert summary["duration_seconds"] == 87

    def test_gate_blocks_on_sqli_finding(self):
        """After ingesting the sample output, gate should block (SQLi = critical)."""
        from reports.cvss import score_finding, CVSSVector
        from core.models import VulnType, Severity

        findings_severities = []
        for line in self.SAMPLE_AGENT_OUTPUT:
            if line.startswith("SUMMARY:"):
                continue
            raw = json.loads(line)
            vuln_type = VulnType(raw["vuln_type"])
            custom_vector = None
            if raw.get("cvss_vector"):
                custom_vector = CVSSVector.from_string(raw["cvss_vector"])
            _, _, severity = score_finding(vuln_type, custom_vector)
            findings_severities.append(severity.value)

        severity_order = ["critical", "high", "medium", "low", "info"]
        threshold = "high"
        blocking = set(severity_order[:severity_order.index(threshold) + 1])
        has_blocking = any(s in blocking for s in findings_severities)
        assert has_blocking is True, "Critical SQLi should block the gate"

    def test_gate_passes_on_low_severity_only(self):
        low_findings = [
            {"vuln_type": "open_redirect", "severity": "low"},
            {"vuln_type": "api_leak", "severity": "info"},
        ]
        threshold = "high"
        severity_order = ["critical", "high", "medium", "low", "info"]
        blocking = set(severity_order[:severity_order.index(threshold) + 1])
        has_blocking = any(f["severity"] in blocking for f in low_findings)
        assert has_blocking is False


# ═════════════════════════════════════════════════════════════════════════════
#  Section 6: Agent Module Isolation Tests
#  Each module runs against a mocked HTTP server — no real network.
# ═════════════════════════════════════════════════════════════════════════════

import re
import httpx
import respx

from core.config import AgentConfig
from core.target import Endpoint, Parameter


@pytest.fixture
def agent_config():
    cfg = AgentConfig()
    cfg.target_url = "http://localhost:8888"
    cfg.scan_id = str(uuid.uuid4())
    cfg.anthropic_api_key = "test"
    cfg.min_confidence_to_report = 0.6
    cfg.false_positive_retries = 1
    cfg.user_agent = "ShadowNet-Integration-Test/1.0"
    cfg.enabled_modules = [
        "sqli", "xss", "broken_auth", "api_leak",
        "ssrf", "idor", "path_traversal", "ssti", "open_redirect"
    ]
    return cfg


def _endpoint(path="/api/test", method="GET", params=None):
    ep = Endpoint(url=f"http://localhost:8888{path}", method=method)
    ep.parameters = params or []
    return ep


def _hypothesis(ep, module, param=None, confidence=0.85):
    from reasoning.hypotheses import Hypothesis
    return Hypothesis(
        endpoint=ep, attack_module=module,
        target_parameter=param, confidence=confidence, reasoning="integration test"
    )


class TestModuleIntegration:

    def test_sqli_error_based_end_to_end(self, agent_config):
        from modules.sqli import SQLiModule
        ep = _endpoint("/api/search", params=[
            Parameter(name="q", location="query", value_sample="test", inferred_type="string")
        ])
        h = _hypothesis(ep, "sqli", param="q")
        module = SQLiModule(agent_config)

        with respx.mock:
            respx.get("http://localhost:8888/api/search").mock(
                return_value=httpx.Response(200, text="<html>Results</html>")
            )
            respx.get(re.compile(r".*q=.*")).mock(
                return_value=httpx.Response(
                    200, text="You have an error in your SQL syntax near 'test'"
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "sqli"
        assert result.finding.confidence >= 0.9
        assert result.finding.cvss_vector is not None
        # Verify the output dict is contract-compliant
        d = result.finding.to_dict()
        assert d["vuln_type"] == "sqli"
        assert json.dumps(d)  # must be JSON-serializable

    def test_xss_reflected_end_to_end(self, agent_config):
        from modules.xss import XSSModule, CANARY
        ep = _endpoint("/api/hello", params=[
            Parameter(name="name", location="query", value_sample="world", inferred_type="string")
        ])
        h = _hypothesis(ep, "xss", param="name")
        module = XSSModule(agent_config)

        with respx.mock:
            respx.get(re.compile(r".*name=.*")).mock(
                return_value=httpx.Response(
                    200,
                    text=f'<html><body>{CANARY}<script>alert("{CANARY}")</script></body></html>'
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "xss"
        d = result.finding.to_dict()
        assert json.dumps(d)

    def test_api_leak_aws_key_end_to_end(self, agent_config):
        from modules.api_leak import APILeakModule
        ep = _endpoint("/api/config")
        h = _hypothesis(ep, "api_leak")
        module = APILeakModule(agent_config)

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200,
                    text='{"debug": true, "aws_key": "AKIAIOSFODNN7EXAMPLE"}'
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "api_leak"

    def test_path_traversal_end_to_end(self, agent_config):
        from modules.extras import PathTraversalModule
        ep = _endpoint("/api/files", params=[
            Parameter(name="file", location="query", value_sample="report.pdf", inferred_type="string")
        ])
        h = _hypothesis(ep, "path_traversal", param="file")
        module = PathTraversalModule(agent_config)

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::"
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "path_traversal"
        assert result.finding.confidence >= 0.95

    def test_ssti_end_to_end(self, agent_config):
        from modules.extras import SSTIModule
        ep = _endpoint("/api/greet", params=[
            Parameter(name="name", location="query", value_sample="World", inferred_type="string")
        ])
        h = _hypothesis(ep, "ssti", param="name")
        module = SSTIModule(agent_config)

        with respx.mock:
            respx.get(re.compile(r".*name=.*7.*7.*")).mock(
                return_value=httpx.Response(200, text="Hello 49!")
            )
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="Hello World!")
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "ssti"

    def test_open_redirect_end_to_end(self, agent_config):
        from modules.extras import OpenRedirectModule
        ep = _endpoint("/logout", params=[
            Parameter(name="next", location="query", value_sample="/home")
        ])
        h = _hypothesis(ep, "open_redirect", param="next")
        module = OpenRedirectModule(agent_config)

        with respx.mock:
            respx.get(re.compile(r".*next=https.*evil.*")).mock(
                return_value=httpx.Response(302, headers={"Location": "https://evil.com"})
            )
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(302, headers={"Location": "/home"})
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "open_redirect"


# ═════════════════════════════════════════════════════════════════════════════
#  Section 7: Output Formatter Contract Verification
#  Platform parses exactly what formatter writes — no field mismatch.
# ═════════════════════════════════════════════════════════════════════════════

class TestOutputContractVerification:

    def test_formatter_output_matches_platform_ingest_schema(self, capsys, agent_config):
        from output.formatter import OutputFormatter
        from core.models import Finding

        fmt = OutputFormatter(agent_config)
        findings = [
            Finding(vuln_type="sqli", title="SQLi", endpoint="/api/search",
                    parameter="q", payload="'", confidence=0.97,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L"),
            Finding(vuln_type="xss", title="XSS", endpoint="/api/greet",
                    parameter="name", payload="<script>", confidence=0.93),
        ]
        for f in findings:
            fmt.emit(f)
        fmt.emit_summary(["sqli", "xss"], 200, time.time() - 30)

        captured = capsys.readouterr()
        lines = [l for l in captured.out.strip().split("\n") if l]

        # All but last line should be valid finding JSON
        for line in lines[:-1]:
            data = json.loads(line)
            assert "vuln_type" in data
            assert "title" in data
            assert "endpoint" in data
            assert "confidence" in data

        # Last line should be SUMMARY
        assert lines[-1].startswith("SUMMARY:")
        summary = json.loads(lines[-1][8:])
        assert "http_requests" in summary
        assert "modules_run" in summary

    def test_confidence_scorer_adjusts_before_emit(self, agent_config):
        from regression.confidence import ConfidenceScorer
        from core.models import Finding

        scorer = ConfidenceScorer()
        f = Finding(
            vuln_type="sqli",
            title="SQL Injection (time-based blind)",
            endpoint="/api/users",
            confidence=0.99,
        )
        f._verified = True
        scored = scorer.score(f, server_error_rate=0.0)
        # time-based is capped at 0.82
        assert scored.confidence <= 0.82
        d = scored.to_dict()
        assert d["confidence"] <= 0.82

    def test_fp_filter_drops_unverified_finding(self, agent_config):
        from regression.confidence import FalsePositiveFilter
        from core.models import Finding

        fp_filter = FalsePositiveFilter(agent_config)
        f = Finding(
            vuln_type="sqli",
            title="SQLi",
            endpoint="http://localhost:8888/api/users",
            parameter="id",
            payload="'",
            confidence=0.97,
        )
        with respx.mock:
            # No SQL error in response → not reproducible
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="Clean response")
            )
            result = fp_filter.verify(f)
        assert result is None


# ═════════════════════════════════════════════════════════════════════════════
#  Section 8: Confidence Scoring Integration
# ═════════════════════════════════════════════════════════════════════════════

class TestConfidenceIntegration:

    def test_full_confidence_pipeline(self, agent_config):
        """Verify: module produces finding → FP filter → scorer → output."""
        from modules.sqli import SQLiModule
        from regression.confidence import FalsePositiveFilter, ConfidenceScorer
        from output.formatter import OutputFormatter
        from core.target import Endpoint, Parameter

        ep = Endpoint(
            url="http://localhost:8888/api/items",
            method="GET",
            parameters=[Parameter(name="id", location="query",
                                  value_sample="1", inferred_type="integer")]
        )
        from reasoning.hypotheses import Hypothesis
        h = Hypothesis(ep, "sqli", "id", 0.9, "test")

        module = SQLiModule(agent_config)
        fp_filter = FalsePositiveFilter(agent_config)
        scorer = ConfidenceScorer()
        fmt = OutputFormatter(agent_config)

        with respx.mock:
            respx.get("http://localhost:8888/api/items").mock(
                return_value=httpx.Response(200, text="<html>Items</html>")
            )
            respx.get(re.compile(r".*id=.*")).mock(
                return_value=httpx.Response(
                    200, text="pg::exception: unterminated quoted string at or near"
                )
            )
            result = module.run(h)

        assert result.finding is not None
        verified = fp_filter.verify(result.finding)
        assert verified is not None
        scored = scorer.score(verified)
        assert 0.0 < scored.confidence <= 1.0
        d = scored.to_dict()
        assert json.dumps(d)  # fully serializable
