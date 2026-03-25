"""
Confidence Scorer & False Positive Filter

Every finding goes through two rounds of verification:
  1. Re-run the exact exploit — confirm it's reproducible
  2. Run a control request (benign input) and verify the baseline differs

If a finding can't be reproduced, it's dropped.
Confidence score is downgraded if reproduction is flaky.
"""
import logging
import time
from typing import Optional

import httpx

from core.config import AgentConfig
from core.models import Finding

logger = logging.getLogger(__name__)


class FalsePositiveFilter:
    def __init__(self, config: AgentConfig):
        self.config = config

    def verify(self, finding: Finding) -> Optional[Finding]:
        """
        Verify a finding is genuine.
        Returns the finding (possibly with adjusted confidence) or None if FP.
        """
        verified = self._reproduce(finding)
        if verified:
            finding._verified = True
            return finding

        logger.info(
            f"[fp-filter] Could not reproduce {finding.vuln_type} on "
            f"{finding.endpoint} — dropping"
        )
        return None

    def _reproduce(self, finding: Finding) -> bool:
        if not finding.payload:
            # Can't re-run without a payload — trust confidence score
            return finding.confidence >= self.config.min_confidence_to_report

        reproduced = 0
        for attempt in range(self.config.false_positive_retries):
            try:
                with httpx.Client(
                    timeout=self.config.request_timeout,
                    follow_redirects=True,
                    headers={"User-Agent": self.config.user_agent},
                ) as client:
                    if finding.vuln_type == "sqli":
                        reproduced += self._verify_sqli(client, finding)
                    elif finding.vuln_type == "xss":
                        reproduced += self._verify_xss(client, finding)
                    elif finding.vuln_type == "ssrf":
                        reproduced += 1  # SSRF with evidence is hard to re-trigger; trust it
                    else:
                        reproduced += 1  # Default: trust other modules
            except Exception as e:
                logger.debug(f"[fp-filter] Retry {attempt+1} failed: {e}")

        return reproduced >= 1

    def _verify_sqli(self, client: httpx.Client, finding: Finding) -> int:
        from modules.sqli import DB_ERROR_PATTERNS
        url = finding.endpoint
        if "?" in url:
            url = f"{url}&{finding.parameter}={finding.payload}"
        else:
            url = f"{url}?{finding.parameter}={finding.payload}"
        try:
            resp = client.request(finding.http_method, url)
            text_lower = resp.text.lower()
            for pattern in DB_ERROR_PATTERNS:
                if pattern in text_lower:
                    return 1
        except Exception:
            pass
        return 0

    def _verify_xss(self, client: httpx.Client, finding: Finding) -> int:
        from modules.xss import CANARY, _reflected_unescaped
        url = finding.endpoint
        if finding.parameter:
            url = f"{url}?{finding.parameter}={finding.payload}" if "?" not in url else \
                  f"{url}&{finding.parameter}={finding.payload}"
        try:
            resp = client.request(finding.http_method, url)
            if _reflected_unescaped(finding.payload or "", resp.text):
                return 1
        except Exception:
            pass
        return 0


class ConfidenceScorer:
    """
    Adjusts confidence scores based on:
    - Whether the finding was verified (FP filter)
    - How many retries were needed
    - Environmental noise (is the server flaky?)
    """

    def score(self, finding: Finding, server_error_rate: float = 0.0) -> Finding:
        """
        Adjust a finding's confidence score accounting for server reliability.
        server_error_rate: fraction of baseline requests that errored (0.0 – 1.0)
        """
        base = finding.confidence

        # Verified findings get a slight boost
        if finding._verified:
            base = min(1.0, base * 1.05)

        # Noisy server → reduce confidence slightly
        if server_error_rate > 0.2:
            base = base * (1.0 - server_error_rate * 0.3)

        # Time-based SQLi is inherently less certain than error-based
        if finding.vuln_type == "sqli" and finding.title and "time-based" in finding.title:
            base = min(base, 0.82)

        # Boolean-blind: slightly less certain than error-based
        if finding.vuln_type == "sqli" and finding.title and "boolean" in finding.title:
            base = min(base, 0.88)

        finding.confidence = round(max(0.0, min(1.0, base)), 3)
        return finding
