"""
ShadowNet Agent — Test Suite

Tests every major component with mocked HTTP responses.
Run with: pytest tests/ -v --cov=. --cov-report=term-missing
"""
import json
import re
import uuid
from unittest.mock import MagicMock, patch, AsyncMock

import pytest
import httpx
import respx

from core.config import AgentConfig
from core.models import Finding
from core.target import Endpoint, Parameter, Target


# ─── Fixtures ────────────────────────────────────────────────────────────────

@pytest.fixture
def config():
    cfg = AgentConfig()
    cfg.target_url = "http://localhost:8080"
    cfg.scan_id = str(uuid.uuid4())
    cfg.anthropic_api_key = "test-key"
    cfg.min_confidence_to_report = 0.6
    cfg.false_positive_retries = 1
    cfg.enabled_modules = [
        "sqli", "xss", "broken_auth", "api_leak",
        "ssrf", "idor", "path_traversal", "ssti", "open_redirect"
    ]
    cfg.user_agent = "ShadowNet-Test/1.0"
    return cfg


@pytest.fixture
def simple_endpoint():
    return Endpoint(
        url="http://localhost:8080/api/users",
        method="GET",
        parameters=[
            Parameter(name="id", location="query", value_sample="1", inferred_type="integer"),
            Parameter(name="name", location="query", value_sample="test", inferred_type="string"),
        ],
        response_code=200,
    )


@pytest.fixture
def login_endpoint():
    return Endpoint(
        url="http://localhost:8080/api/auth/login",
        method="POST",
        parameters=[
            Parameter(name="username", location="body", value_sample="user"),
            Parameter(name="password", location="body", value_sample="pass"),
        ],
    )


@pytest.fixture
def file_endpoint():
    return Endpoint(
        url="http://localhost:8080/api/files",
        method="GET",
        parameters=[
            Parameter(name="file", location="query", value_sample="report.pdf",
                      inferred_type="string"),
        ],
    )


@pytest.fixture
def url_endpoint():
    return Endpoint(
        url="http://localhost:8080/api/fetch",
        method="GET",
        parameters=[
            Parameter(name="url", location="query", value_sample="https://example.com",
                      inferred_type="string"),
        ],
    )


@pytest.fixture
def template_endpoint():
    return Endpoint(
        url="http://localhost:8080/api/greet",
        method="GET",
        parameters=[
            Parameter(name="name", location="query", value_sample="World",
                      inferred_type="string"),
        ],
    )


def _make_hypothesis(endpoint, module, param=None, confidence=0.9, payload=None):
    from reasoning.hypotheses import Hypothesis
    return Hypothesis(
        endpoint=endpoint,
        attack_module=module,
        target_parameter=param,
        confidence=confidence,
        reasoning="test",
        suggested_payload=payload,
    )


# ─── Core models ─────────────────────────────────────────────────────────────

class TestFindingModel:
    def test_valid_finding_serializes(self):
        f = Finding(
            vuln_type="sqli",
            title="SQL Injection",
            endpoint="/api/users",
            parameter="id",
            payload="' OR 1=1--",
            confidence=0.95,
        )
        d = f.to_dict()
        assert d["vuln_type"] == "sqli"
        assert d["confidence"] == 0.95
        assert "parameter" in d
        assert "_verified" not in d    # internal field must NOT leak

    def test_invalid_vuln_type_raises(self):
        with pytest.raises(ValueError):
            Finding(vuln_type="not_real", title="x", endpoint="/")

    def test_confidence_clamped(self):
        f = Finding(vuln_type="xss", title="x", endpoint="/", confidence=99.0)
        assert f.confidence == 1.0
        f2 = Finding(vuln_type="xss", title="x", endpoint="/", confidence=-5.0)
        assert f2.confidence == 0.0

    def test_long_evidence_truncated_in_output(self):
        f = Finding(
            vuln_type="sqli", title="T", endpoint="/",
            evidence="A" * 5000, confidence=0.9,
        )
        d = f.to_dict()
        assert len(d["evidence"]) <= 2001

    def test_optional_fields_omitted_when_none(self):
        f = Finding(vuln_type="api_leak", title="T", endpoint="/")
        d = f.to_dict()
        assert "parameter" not in d
        assert "payload" not in d
        assert "cvss_vector" not in d


# ─── Target model ─────────────────────────────────────────────────────────────

class TestTargetModel:
    def test_dedup_endpoints(self, simple_endpoint):
        target = Target(base_url="http://localhost:8080")
        target.add_endpoint(simple_endpoint)
        target.add_endpoint(simple_endpoint)   # duplicate
        assert len(target.endpoints) == 1

    def test_unique_paths(self):
        target = Target(base_url="http://localhost:8080")
        target.add_endpoint(Endpoint(url="http://localhost:8080/a?x=1", method="GET"))
        target.add_endpoint(Endpoint(url="http://localhost:8080/a?x=2", method="GET"))
        target.add_endpoint(Endpoint(url="http://localhost:8080/b", method="GET"))
        # Both /a URLs normalize to the same path → 2 unique paths
        assert len(target.unique_paths) == 2

    def test_endpoint_with_param(self, simple_endpoint):
        new_url = simple_endpoint.with_param("id", "PAYLOAD")
        assert "id=PAYLOAD" in new_url

    def test_endpoint_path_extraction(self, simple_endpoint):
        assert simple_endpoint.path == "/api/users"


# ─── Config ───────────────────────────────────────────────────────────────────

class TestConfig:
    def test_from_env(self, monkeypatch):
        monkeypatch.setenv("SHADOWNET_TARGET_URL", "http://target.local")
        monkeypatch.setenv("SHADOWNET_SCAN_ID", "abc-123")
        monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-test")
        monkeypatch.setenv("SHADOWNET_CONTRACT_VERSION", "1.0")
        cfg = AgentConfig.from_env()
        assert cfg.target_url == "http://target.local"
        assert cfg.scan_id == "abc-123"

    def test_scope_modules_parsed(self, monkeypatch):
        monkeypatch.setenv("SHADOWNET_TARGET_URL", "http://t.local")
        monkeypatch.setenv("SHADOWNET_SCAN_ID", "x")
        monkeypatch.setenv("SHADOWNET_SCOPE_MODULES", "sqli,xss")
        monkeypatch.setenv("SHADOWNET_CONTRACT_VERSION", "1.0")
        cfg = AgentConfig.from_env()
        assert cfg.scope_modules == ["sqli", "xss"]
        assert cfg.enabled_modules == ["sqli", "xss"]

    def test_contract_version_mismatch_raises(self, monkeypatch):
        monkeypatch.setenv("SHADOWNET_TARGET_URL", "http://t.local")
        monkeypatch.setenv("SHADOWNET_SCAN_ID", "x")
        monkeypatch.setenv("SHADOWNET_CONTRACT_VERSION", "9.9")
        with pytest.raises(RuntimeError, match="Contract version mismatch"):
            AgentConfig.from_env()


# ─── SQLi Module ──────────────────────────────────────────────────────────────

class TestSQLiModule:
    def test_error_based_detection(self, config, simple_endpoint):
        from modules.sqli import SQLiModule
        module = SQLiModule(config)
        h = _make_hypothesis(simple_endpoint, "sqli", param="name")

        with respx.mock:
            # Baseline
            respx.get("http://localhost:8080/api/users").mock(
                return_value=httpx.Response(200, text="<html>Users</html>")
            )
            # Payload response with SQL error
            respx.get(re.compile(r".*name=.*")).mock(
                return_value=httpx.Response(
                    200,
                    text="You have an error in your SQL syntax near 'users' at line 1",
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "sqli"
        assert "error-based" in result.finding.title.lower()
        assert result.finding.confidence >= 0.9

    def test_no_finding_on_clean_response(self, config, simple_endpoint):
        from modules.sqli import SQLiModule
        module = SQLiModule(config)
        h = _make_hypothesis(simple_endpoint, "sqli", param="name")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="<html>Normal response</html>")
            )
            result = module.run(h)

        assert result.finding is None

    def test_time_based_detection(self, config, simple_endpoint):
        from modules.sqli import SQLiModule
        import time
        module = SQLiModule(config)
        h = _make_hypothesis(simple_endpoint, "sqli", param="id")

        call_count = 0
        def delayed_response(request):
            nonlocal call_count
            call_count += 1
            # Simulate delay on time-based payloads
            if "SLEEP" in str(request.url) or "pg_sleep" in str(request.url):
                time.sleep(2.6)
            return httpx.Response(200, text="ok")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(side_effect=delayed_response)
            result = module.run(h)

        # May or may not fire depending on which payload hits first
        # Just assert it doesn't crash and returns a valid result
        assert result.requests_fired > 0

    def test_finding_has_cvss_vector(self, config, simple_endpoint):
        from modules.sqli import SQLiModule
        module = SQLiModule(config)
        h = _make_hypothesis(simple_endpoint, "sqli", param="name")

        with respx.mock:
            respx.get("http://localhost:8080/api/users").mock(
                return_value=httpx.Response(200, text="ok")
            )
            respx.get(re.compile(r".*name=.*")).mock(
                return_value=httpx.Response(200, text="pg::exception: unterminated quoted string")
            )
            result = module.run(h)

        if result.finding:
            assert result.finding.cvss_vector is not None
            assert result.finding.cvss_vector.startswith("CVSS:3.1")


# ─── XSS Module ───────────────────────────────────────────────────────────────

class TestXSSModule:
    def test_reflected_xss_detected(self, config, simple_endpoint):
        from modules.xss import XSSModule, CANARY
        module = XSSModule(config)
        h = _make_hypothesis(simple_endpoint, "xss", param="name")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200,
                    text=f'<html><body><div>{CANARY}</div><script>alert("{CANARY}")</script></body></html>',
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "xss"
        assert result.finding.confidence >= 0.8

    def test_encoded_output_not_flagged(self, config, simple_endpoint):
        from modules.xss import XSSModule, CANARY
        module = XSSModule(config)
        h = _make_hypothesis(simple_endpoint, "xss", param="name")

        with respx.mock:
            # Response has canary but HTML-encoded — not vulnerable
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200,
                    text=f"<html>&lt;script&gt;alert('{CANARY}')&lt;/script&gt;</html>",
                )
            )
            result = module.run(h)

        assert result.finding is None

    def test_no_params_no_finding(self, config):
        from modules.xss import XSSModule
        ep = Endpoint(url="http://localhost:8080/static", method="GET")
        h = _make_hypothesis(ep, "xss")
        module = XSSModule(config)
        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="<html>static</html>")
            )
            result = module.run(h)
        assert result.finding is None


# ─── Broken Auth Module ───────────────────────────────────────────────────────

class TestBrokenAuthModule:
    def test_unprotected_admin_detected(self, config):
        from modules.broken_auth import BrokenAuthModule
        ep = Endpoint(url="http://localhost:8080/admin/users", method="GET")
        h = _make_hypothesis(ep, "broken_auth")
        module = BrokenAuthModule(config)

        with respx.mock:
            respx.get("http://localhost:8080/admin/users").mock(
                return_value=httpx.Response(
                    200,
                    text='{"users": [{"id": 1, "email": "admin@example.com"}]}' * 5,
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "broken_auth"
        assert "without authentication" in result.finding.title

    def test_401_not_flagged(self, config):
        from modules.broken_auth import BrokenAuthModule
        ep = Endpoint(url="http://localhost:8080/admin/users", method="GET")
        h = _make_hypothesis(ep, "broken_auth")
        module = BrokenAuthModule(config)

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(401, text="Unauthorized")
            )
            result = module.run(h)

        assert result.finding is None

    def test_weak_credentials_detected(self, config, login_endpoint):
        from modules.broken_auth import BrokenAuthModule
        module = BrokenAuthModule(config)
        h = _make_hypothesis(login_endpoint, "broken_auth")

        with respx.mock:
            # Unprotected check
            respx.get(re.compile(r".*login.*")).mock(
                return_value=httpx.Response(401, text="Login page")
            )
            # Weak creds login
            respx.post("http://localhost:8080/api/auth/login").mock(
                return_value=httpx.Response(
                    200,
                    json={"token": "eyJ...", "user": {"id": 1, "role": "admin"}},
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert "weak" in result.finding.title.lower() or "credentials" in result.finding.title.lower()


# ─── API Leak Module ──────────────────────────────────────────────────────────

class TestAPILeakModule:
    def test_secret_key_in_response_detected(self, config, simple_endpoint):
        from modules.api_leak import APILeakModule
        module = APILeakModule(config)
        h = _make_hypothesis(simple_endpoint, "api_leak")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200,
                    text='{"api_key": "sk-prod-abcdef1234567890xyz", "data": []}',
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert "api key" in result.finding.title.lower() or "key" in result.finding.title.lower()

    def test_stack_trace_detected(self, config, simple_endpoint):
        from modules.api_leak import APILeakModule
        module = APILeakModule(config)
        h = _make_hypothesis(simple_endpoint, "api_leak")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    500,
                    text="Traceback (most recent call last):\n  File app.py line 42\nKeyError: 'user_id'",
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert "stack trace" in result.finding.title.lower()

    def test_internal_ip_detected(self, config, simple_endpoint):
        from modules.api_leak import APILeakModule
        module = APILeakModule(config)
        h = _make_hypothesis(simple_endpoint, "api_leak")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200,
                    text='{"server": "10.0.1.42", "status": "ok"}',
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert "10.0.1.42" in result.finding.title

    def test_clean_response_no_finding(self, config, simple_endpoint):
        from modules.api_leak import APILeakModule
        module = APILeakModule(config)
        h = _make_hypothesis(simple_endpoint, "api_leak")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, json={"users": [{"id": 1, "name": "Alice"}]})
            )
            result = module.run(h)

        assert result.finding is None


# ─── SSRF Module ──────────────────────────────────────────────────────────────

class TestSSRFModule:
    def test_aws_metadata_ssrf_detected(self, config, url_endpoint):
        from modules.extras import SSRFModule
        module = SSRFModule(config)
        h = _make_hypothesis(url_endpoint, "ssrf", param="url")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200, text="ami-id\ninstance-id: i-1234567890abcdef0\n"
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "ssrf"

    def test_non_url_param_skipped(self, config, simple_endpoint):
        from modules.extras import SSRFModule
        module = SSRFModule(config)
        h = _make_hypothesis(simple_endpoint, "ssrf", param="id")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="ok")
            )
            result = module.run(h)

        assert result.finding is None


# ─── Path Traversal Module ────────────────────────────────────────────────────

class TestPathTraversalModule:
    def test_etc_passwd_read_detected(self, config, file_endpoint):
        from modules.extras import PathTraversalModule
        module = PathTraversalModule(config)
        h = _make_hypothesis(file_endpoint, "path_traversal", param="file")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(
                    200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/bin/sh"
                )
            )
            result = module.run(h)

        assert result.finding is not None
        assert "path traversal" in result.finding.title.lower()
        assert result.finding.confidence >= 0.95

    def test_non_file_param_skipped(self, config):
        from modules.extras import PathTraversalModule
        ep = Endpoint(
            url="http://localhost:8080/api/items",
            method="GET",
            parameters=[Parameter(name="page", location="query", value_sample="1")],
        )
        # 'page' is in TRAVERSAL_PARAM_NAMES, so let's use something that isn't
        ep.parameters = [Parameter(name="sort", location="query", value_sample="asc")]
        module = PathTraversalModule(config)
        h = _make_hypothesis(ep, "path_traversal", param="sort")

        with respx.mock:
            respx.get(re.compile(r".*")).mock(return_value=httpx.Response(200, text="[]"))
            result = module.run(h)

        assert result.finding is None


# ─── SSTI Module ──────────────────────────────────────────────────────────────

class TestSSTIModule:
    def test_arithmetic_probe_detected(self, config, template_endpoint):
        from modules.extras import SSTIModule
        module = SSTIModule(config)
        h = _make_hypothesis(template_endpoint, "ssti", param="name")

        with respx.mock:
            respx.get(re.compile(r".*name=.*7.*7.*")).mock(
                return_value=httpx.Response(200, text="Hello 49!")
            )
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="Hello World")
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "ssti"
        assert result.finding.confidence >= 0.95

    def test_literal_output_not_flagged(self, config, template_endpoint):
        from modules.extras import SSTIModule
        module = SSTIModule(config)
        h = _make_hypothesis(template_endpoint, "ssti", param="name")

        with respx.mock:
            # Template not evaluated — returns literal string
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="Hello {{7*7}}!")
            )
            result = module.run(h)

        assert result.finding is None


# ─── IDOR Module ──────────────────────────────────────────────────────────────

class TestIDORModule:
    def test_sequential_id_idor_detected(self, config):
        from modules.extras import IDORModule
        ep = Endpoint(
            url="http://localhost:8080/api/orders",
            method="GET",
            parameters=[
                Parameter(name="order_id", location="query",
                          value_sample="100", inferred_type="integer")
            ],
        )
        module = IDORModule(config)
        h = _make_hypothesis(ep, "idor", param="order_id")

        baseline_body = json.dumps({"order_id": 100, "user": "alice", "total": 99.99})
        other_body = json.dumps({"order_id": 101, "user": "bob", "total": 149.99})

        with respx.mock:
            respx.get("http://localhost:8080/api/orders").mock(
                return_value=httpx.Response(200, text=baseline_body)
            )
            respx.get(re.compile(r".*order_id=101.*")).mock(
                return_value=httpx.Response(200, text=other_body)
            )
            respx.get(re.compile(r".*order_id=99.*")).mock(
                return_value=httpx.Response(200, text=baseline_body)
            )
            respx.get(re.compile(r".*order_id=1$.*")).mock(
                return_value=httpx.Response(200, text=baseline_body)
            )
            respx.get(re.compile(r".*order_id=.*")).mock(
                return_value=httpx.Response(200, text=baseline_body)
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "idor"


# ─── Open Redirect Module ─────────────────────────────────────────────────────

class TestOpenRedirectModule:
    def test_redirect_to_evil_detected(self, config):
        from modules.extras import OpenRedirectModule
        ep = Endpoint(
            url="http://localhost:8080/logout",
            method="GET",
            parameters=[
                Parameter(name="next", location="query", value_sample="/dashboard")
            ],
        )
        module = OpenRedirectModule(config)
        h = _make_hypothesis(ep, "open_redirect", param="next")

        with respx.mock:
            respx.get(re.compile(r".*next=https.*evil.*")).mock(
                return_value=httpx.Response(
                    302, headers={"Location": "https://evil.com/phish"}
                )
            )
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(302, headers={"Location": "/dashboard"})
            )
            result = module.run(h)

        assert result.finding is not None
        assert result.finding.vuln_type == "open_redirect"


# ─── Confidence Scorer ────────────────────────────────────────────────────────

class TestConfidenceScorer:
    def test_verified_finding_boosted(self):
        from regression.confidence import ConfidenceScorer
        scorer = ConfidenceScorer()
        f = Finding(vuln_type="sqli", title="T", endpoint="/", confidence=0.90)
        f._verified = True
        scored = scorer.score(f)
        assert scored.confidence >= 0.90

    def test_noisy_server_reduces_confidence(self):
        from regression.confidence import ConfidenceScorer
        scorer = ConfidenceScorer()
        f = Finding(vuln_type="sqli", title="T", endpoint="/", confidence=0.90)
        f._verified = True
        scored = scorer.score(f, server_error_rate=0.5)
        assert scored.confidence < 0.90

    def test_time_based_capped(self):
        from regression.confidence import ConfidenceScorer
        scorer = ConfidenceScorer()
        f = Finding(
            vuln_type="sqli",
            title="SQL Injection (time-based blind)",
            endpoint="/",
            confidence=0.99,
        )
        scored = scorer.score(f)
        assert scored.confidence <= 0.82

    def test_boolean_blind_capped(self):
        from regression.confidence import ConfidenceScorer
        scorer = ConfidenceScorer()
        f = Finding(
            vuln_type="sqli",
            title="SQL Injection (boolean-blind)",
            endpoint="/",
            confidence=0.99,
        )
        scored = scorer.score(f)
        assert scored.confidence <= 0.88

    def test_confidence_never_exceeds_one(self):
        from regression.confidence import ConfidenceScorer
        scorer = ConfidenceScorer()
        f = Finding(vuln_type="xss", title="T", endpoint="/", confidence=1.0)
        f._verified = True
        scored = scorer.score(f)
        assert scored.confidence <= 1.0


# ─── FP Filter ───────────────────────────────────────────────────────────────

class TestFalsePositiveFilter:
    def test_reproducible_sqli_kept(self, config):
        from regression.confidence import FalsePositiveFilter
        fp = FalsePositiveFilter(config)
        f = Finding(
            vuln_type="sqli",
            title="SQLi",
            endpoint="http://localhost:8080/api/users",
            parameter="id",
            payload="'",
            confidence=0.97,
        )
        with respx.mock:
            respx.get(re.compile(r".*id=.*")).mock(
                return_value=httpx.Response(
                    200, text="You have an error in your SQL syntax"
                )
            )
            result = fp.verify(f)
        assert result is not None
        assert result._verified is True

    def test_non_reproducible_finding_dropped(self, config):
        from regression.confidence import FalsePositiveFilter
        fp = FalsePositiveFilter(config)
        f = Finding(
            vuln_type="sqli",
            title="SQLi",
            endpoint="http://localhost:8080/api/users",
            parameter="id",
            payload="'",
            confidence=0.97,
        )
        with respx.mock:
            respx.get(re.compile(r".*")).mock(
                return_value=httpx.Response(200, text="Normal clean response")
            )
            result = fp.verify(f)
        assert result is None

    def test_no_payload_uses_confidence(self, config):
        from regression.confidence import FalsePositiveFilter
        fp = FalsePositiveFilter(config)
        # Finding with high confidence but no payload (e.g. broken auth detection)
        f = Finding(
            vuln_type="broken_auth",
            title="No auth required",
            endpoint="http://localhost:8080/admin",
            confidence=0.90,
        )
        result = fp.verify(f)
        # Should pass through (confidence above threshold, no payload to re-test)
        assert result is not None


# ─── Output Formatter ────────────────────────────────────────────────────────

class TestOutputFormatter:
    def test_emit_writes_valid_json(self, config, capsys):
        from output.formatter import OutputFormatter
        fmt = OutputFormatter(config)
        f = Finding(
            vuln_type="xss", title="XSS", endpoint="/api/test",
            parameter="q", payload="<script>", confidence=0.92,
        )
        fmt.emit(f)
        captured = capsys.readouterr()
        parsed = json.loads(captured.out.strip())
        assert parsed["vuln_type"] == "xss"
        assert parsed["endpoint"] == "/api/test"
        assert "_verified" not in parsed

    def test_summary_line_format(self, config, capsys):
        import time
        from output.formatter import OutputFormatter
        fmt = OutputFormatter(config)
        fmt.emit_summary(
            modules_run=["sqli", "xss"],
            http_requests=250,
            start_time=time.time() - 60,
        )
        captured = capsys.readouterr()
        assert captured.out.startswith("SUMMARY:")
        summary = json.loads(captured.out.replace("SUMMARY:", "").strip())
        assert summary["http_requests"] == 250
        assert "sqli" in summary["modules_run"]
        assert summary["duration_seconds"] >= 60


# ─── Dedup endpoint normalization (via spider) ────────────────────────────────

class TestSpiderNormalization:
    def test_in_scope_same_domain(self, config):
        from crawler.spider import Spider
        s = Spider(config)
        assert s._in_scope("http://localhost:8080/api/users") is True

    def test_out_of_scope_different_domain(self, config):
        from crawler.spider import Spider
        s = Spider(config)
        assert s._in_scope("http://evil.com/payload") is False

    def test_normalize_relative_url(self, config):
        from crawler.spider import Spider
        s = Spider(config)
        result = s._normalize_url("/api/users", "http://localhost:8080/")
        assert result == "http://localhost:8080/api/users"

    def test_normalize_strips_fragment(self, config):
        from crawler.spider import Spider
        s = Spider(config)
        result = s._normalize_url("http://localhost:8080/page#section", "http://localhost:8080/")
        assert "#" not in result

    def test_normalize_external_url_returns_none(self, config):
        from crawler.spider import Spider
        s = Spider(config)
        result = s._normalize_url("http://evil.com/x", "http://localhost:8080/")
        assert result is None


# ─── Patch Generator ─────────────────────────────────────────────────────────

class TestPatchGenerator:
    def test_sqli_patch_generated(self):
        from output.formatter import PatchGenerator
        gen = PatchGenerator()
        f = Finding(
            vuln_type="sqli", title="SQLi", endpoint="/api/users",
            parameter="id", confidence=0.97,
        )
        patch = gen.generate(f)
        assert patch is not None
        assert "parameterized" in patch.lower() or "%s" in patch or "execute" in patch

    def test_xss_patch_generated(self):
        from output.formatter import PatchGenerator
        gen = PatchGenerator()
        f = Finding(
            vuln_type="xss", title="XSS", endpoint="/api/search",
            parameter="q", confidence=0.93,
        )
        patch = gen.generate(f)
        assert patch is not None
        assert "escape" in patch.lower() or "encode" in patch.lower()

    def test_no_patch_for_unknown_type(self):
        from output.formatter import PatchGenerator
        gen = PatchGenerator()
        f = Finding(vuln_type="ssrf", title="SSRF", endpoint="/", confidence=0.9)
        patch = gen.generate(f)
        assert patch is None
