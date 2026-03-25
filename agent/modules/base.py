"""
Base Exploit Module

All attack modules inherit from this. Provides:
  - Shared HTTP client with auth
  - Consistent result interface
  - Baseline request/response for comparison
  - Timing helpers
"""
import time
import logging
from abc import ABC, abstractmethod
from typing import Optional

import httpx

from core.config import AgentConfig
from core.models import Finding
from core.target import Endpoint
from reasoning.hypotheses import Hypothesis

logger = logging.getLogger(__name__)


class ExploitResult:
    def __init__(
        self,
        finding: Optional[Finding] = None,
        attempted: int = 0,
        requests_fired: int = 0,
    ):
        self.finding = finding
        self.attempted = attempted
        self.requests_fired = requests_fired


class BaseModule(ABC):
    MODULE_NAME: str = "base"

    def __init__(self, config: AgentConfig):
        self.config = config
        self._requests_fired = 0

    @abstractmethod
    def run(self, hypothesis: Hypothesis) -> ExploitResult:
        """Synchronous entry point — called by the worker pool."""
        ...

    def _client(self, auth_cookies: dict = None, auth_headers: dict = None) -> httpx.Client:
        headers = {"User-Agent": self.config.user_agent}
        if auth_headers:
            headers.update(auth_headers)
        return httpx.Client(
            headers=headers,
            cookies=auth_cookies or {},
            follow_redirects=True,
            timeout=self.config.request_timeout,
        )

    def _request(
        self,
        client: httpx.Client,
        method: str,
        url: str,
        **kwargs,
    ) -> Optional[httpx.Response]:
        self._requests_fired += 1
        try:
            return client.request(method, url, **kwargs)
        except Exception as e:
            logger.debug(f"[{self.MODULE_NAME}] Request failed {method} {url}: {e}")
            return None

    def _baseline(
        self,
        client: httpx.Client,
        endpoint: Endpoint,
    ) -> Optional[httpx.Response]:
        """Fetch the endpoint with no payload for comparison."""
        return self._request(client, endpoint.method, endpoint.url)

    def _differs_significantly(
        self,
        baseline: Optional[httpx.Response],
        attack: Optional[httpx.Response],
        check_length: bool = True,
        check_status: bool = True,
        check_content: Optional[list[str]] = None,
    ) -> bool:
        """
        Determine if the attack response is meaningfully different
        from baseline — the core heuristic for all modules.
        """
        if not attack:
            return False
        if not baseline:
            return True  # can't compare, treat as interesting

        if check_status and attack.status_code != baseline.status_code:
            return True

        if check_length:
            ratio = len(attack.content) / max(len(baseline.content), 1)
            if ratio > 1.5 or ratio < 0.5:
                return True

        if check_content:
            attack_text = attack.text.lower()
            for marker in check_content:
                if marker.lower() in attack_text:
                    return True

        return False
