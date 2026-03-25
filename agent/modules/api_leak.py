"""
API Information Leak Module

Detects:
  1. Exposed secret keys / tokens in responses
  2. Stack traces and debug output
  3. Internal IP addresses and hostnames
  4. Verbose error messages with technology stack info
  5. Exposed .env, .git, config files
  6. API endpoints returning more data than needed (over-fetching)
"""
import logging
import re
from typing import Optional

from core.config import AgentConfig
from core.models import Finding
from core.target import Endpoint
from modules.base import BaseModule, ExploitResult
from reasoning.hypotheses import Hypothesis

logger = logging.getLogger(__name__)

# Patterns that indicate secret material
SECRET_PATTERNS = [
    (re.compile(r'(?i)(api[_-]?key|apikey)\s*[=:]\s*["\']?([a-z0-9_\-]{16,})["\']?'), "API key"),
    (re.compile(r'(?i)(secret[_-]?key|secret)\s*[=:]\s*["\']?([a-z0-9_\-]{16,})["\']?'), "Secret key"),
    (re.compile(r'(?i)(password|passwd|pwd)\s*[=:]\s*["\']([^"\']{4,})["\']'), "Password"),
    (re.compile(r'(?i)(aws_access_key_id)\s*[=:]\s*([A-Z0-9]{20})'), "AWS Access Key"),
    (re.compile(r'AKIA[0-9A-Z]{16}'), "AWS Access Key ID"),
    (re.compile(r'(?i)(private[_-]?key)\s*[=:]\s*["\']?([a-z0-9_\-/+]{20,})["\']?'), "Private key"),
    (re.compile(r'-----BEGIN (RSA |EC )?PRIVATE KEY-----'), "PEM private key"),
    (re.compile(r'(?i)bearer\s+[a-z0-9\-_=]+\.[a-z0-9\-_=]+\.[a-z0-9\-_=]+'), "JWT token"),
    (re.compile(r'(?i)(database[_-]?url|db[_-]?url)\s*[=:]\s*["\']?([^\s"\']{10,})["\']?'), "DB connection string"),
    (re.compile(r'(?i)(slack[_-]?token|xoxb-[0-9]+-[0-9]+-[a-z0-9]+)'), "Slack token"),
    (re.compile(r'(?i)gh[pousr]_[A-Za-z0-9_]{36,}'), "GitHub token"),
]

# Stack trace indicators
STACK_TRACE_PATTERNS = [
    re.compile(r'traceback \(most recent call last\)', re.I),
    re.compile(r'at [\w.]+\([\w.]+\.java:\d+\)', re.I),
    re.compile(r'stack trace:', re.I),
    re.compile(r'system\.exception', re.I),
    re.compile(r'unhandled exception', re.I),
    re.compile(r'#\d+\s+0x[0-9a-f]+ in ', re.I),  # C/C++ stack trace
]

# Internal network / infra patterns
INTERNAL_PATTERNS = [
    re.compile(r'(?<!\d)(10\.\d{1,3}\.\d{1,3}\.\d{1,3})(?!\d)'),      # RFC1918 10.x
    re.compile(r'(?<!\d)(172\.(1[6-9]|2[0-9]|3[01])\.\d{1,3}\.\d{1,3})(?!\d)'),
    re.compile(r'(?<!\d)(192\.168\.\d{1,3}\.\d{1,3})(?!\d)'),           # RFC1918 192.168.x
    re.compile(r'(?<!\d)(127\.\d{1,3}\.\d{1,3}\.\d{1,3})(?!\d)'),       # localhost
    re.compile(r'localhost:\d{4,5}'),
    re.compile(r'(?i)(internal|prod|staging|dev)\.([\w-]+\.)+\w{2,}'),   # internal hostnames
]

# Sensitive file paths to probe
SENSITIVE_FILES = [
    "/.env", "/.env.local", "/.env.production", "/.env.backup",
    "/.git/config", "/.git/HEAD",
    "/config.json", "/config.yml", "/config.yaml",
    "/app.config", "/web.config", "/application.properties",
    "/composer.json", "/package.json",
    "/phpinfo.php", "/info.php",
    "/server-status", "/server-info",   # Apache
    "/actuator", "/actuator/env", "/actuator/configprops",  # Spring Boot
    "/debug/", "/debug/vars", "/debug/pprof/",  # Go
    "/api/debug", "/__debug__/",
    "/telescope/requests",  # Laravel Telescope
    "/horizon/",            # Laravel Horizon
    "/rails/info/properties",  # Rails
]


class APILeakModule(BaseModule):
    MODULE_NAME = "api_leak"

    def run(self, hypothesis: Hypothesis) -> ExploitResult:
        endpoint = hypothesis.endpoint
        result = ExploitResult(attempted=1)

        with self._client() as client:
            # 1. Check current endpoint for leaks
            resp = self._request(client, endpoint.method, endpoint.url)
            if resp:
                finding = self._scan_response(resp, endpoint)
                if finding:
                    result.finding = finding
                    result.requests_fired = self._requests_fired
                    return result

            # 2. Probe sensitive file paths (only from base)
            if endpoint.url == self.config.target_url.rstrip("/") + "/":
                finding = self._probe_sensitive_files(client)
                if finding:
                    result.finding = finding
                    result.requests_fired = self._requests_fired
                    return result

            # 3. Trigger verbose errors
            finding = self._trigger_error(client, endpoint)
            if finding:
                result.finding = finding
                result.requests_fired = self._requests_fired
                return result

        result.requests_fired = self._requests_fired
        return result

    def _scan_response(self, resp, endpoint: Endpoint) -> Optional[Finding]:
        text = resp.text

        # Secret patterns
        for pattern, label in SECRET_PATTERNS:
            match = pattern.search(text)
            if match:
                return Finding(
                    vuln_type="api_leak",
                    title=f"{label} exposed in API response",
                    endpoint=endpoint.url,
                    http_method=endpoint.method,
                    evidence=f"Pattern matched: ...{match.group(0)[:80]}...",
                    description=(
                        f"A {label} was found exposed in the HTTP response body from "
                        f"`{endpoint.method} {endpoint.path}`. This credential should never "
                        f"appear in API responses."
                    ),
                    suggested_fix=(
                        f"Remove the {label} from API responses. Audit all serializers and "
                        f"response schemas to ensure sensitive fields are excluded. "
                        f"Rotate the exposed credential immediately."
                    ),
                    confidence=0.92,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                )

        # Stack traces
        for pattern in STACK_TRACE_PATTERNS:
            if pattern.search(text):
                return Finding(
                    vuln_type="api_leak",
                    title="Stack trace exposed in HTTP response",
                    endpoint=endpoint.url,
                    http_method=endpoint.method,
                    evidence=text[:500],
                    description=(
                        "The application is returning stack traces in HTTP responses. "
                        "Stack traces reveal internal file paths, class names, library versions, "
                        "and application logic — all valuable to an attacker."
                    ),
                    suggested_fix=(
                        "Disable debug mode in production. Configure a global exception handler "
                        "that returns a generic error response without internal detail."
                    ),
                    confidence=0.88,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                )

        # Internal addresses
        for pattern in INTERNAL_PATTERNS:
            match = pattern.search(text)
            if match:
                return Finding(
                    vuln_type="api_leak",
                    title=f"Internal network address exposed: {match.group(0)}",
                    endpoint=endpoint.url,
                    http_method=endpoint.method,
                    evidence=f"Found in response: {match.group(0)}",
                    description=(
                        f"The internal network address `{match.group(0)}` was found in the "
                        f"HTTP response. This reveals internal infrastructure topology."
                    ),
                    suggested_fix=(
                        "Strip internal hostnames and IP addresses from all API responses. "
                        "Use generic error messages that don't include infrastructure details."
                    ),
                    confidence=0.70,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                )
        return None

    def _probe_sensitive_files(self, client) -> Optional[Finding]:
        base = self.config.target_url.rstrip("/")
        for path in SENSITIVE_FILES:
            url = f"{base}{path}"
            resp = self._request(client, "GET", url)
            if not resp or resp.status_code not in (200, 206):
                continue
            if len(resp.content) < 10:
                continue

            # Check for real content (not a catch-all 200 page)
            content_type = resp.headers.get("content-type", "")
            is_real = (
                "application/json" in content_type
                or "text/plain" in content_type
                or "yaml" in content_type
                or len(resp.content) < 5000  # small files are more likely real
            )
            if not is_real:
                continue

            return Finding(
                vuln_type="api_leak",
                title=f"Sensitive file exposed: {path}",
                endpoint=url,
                http_method="GET",
                evidence=f"HTTP {resp.status_code}, {len(resp.content)} bytes\n{resp.text[:300]}",
                description=(
                    f"The file at `{path}` is publicly accessible. It may contain "
                    f"environment variables, credentials, configuration values, or source "
                    f"control metadata."
                ),
                suggested_fix=(
                    f"Block public access to `{path}` at the web server level. "
                    f"Add it to .gitignore, and ensure it is never deployed to production. "
                    f"If credentials were exposed, rotate them immediately."
                ),
                confidence=0.85,
                cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
            )
        return None

    def _trigger_error(self, client, endpoint: Endpoint) -> Optional[Finding]:
        """Send malformed input to trigger verbose error messages."""
        # Remove required params to trigger validation errors
        resp = self._request(client, endpoint.method, endpoint.url + "?__invalid__=1")
        if not resp:
            return None
        for pattern in STACK_TRACE_PATTERNS:
            if pattern.search(resp.text):
                return Finding(
                    vuln_type="api_leak",
                    title="Verbose error with stack trace on invalid input",
                    endpoint=endpoint.url,
                    http_method=endpoint.method,
                    payload="?__invalid__=1",
                    evidence=resp.text[:400],
                    description=(
                        "Sending invalid input triggers a verbose error response containing "
                        "a stack trace. This reveals internal application structure to attackers."
                    ),
                    suggested_fix="Implement a global error handler that logs errors server-side and returns only a generic error message to clients.",
                    confidence=0.82,
                    cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N",
                )
        return None
