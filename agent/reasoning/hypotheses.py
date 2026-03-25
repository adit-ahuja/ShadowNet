"""
Attack Hypothesis Generator

For each discovered endpoint, the LLM reasons about:
  - Which attack types are most likely given the endpoint's shape
  - Which parameters are highest-value targets
  - What payload patterns to prioritize
  - Confidence score for each hypothesis

Output is a ranked list of hypotheses consumed by the exploit modules.
"""
import json
import logging
from dataclasses import dataclass, field
from typing import Optional

from core.config import AgentConfig
from core.target import Endpoint, Target
from reasoning.llm import LLMClient

logger = logging.getLogger(__name__)

HYPOTHESIS_SYSTEM_PROMPT = """You are an expert penetration tester analyzing web application endpoints.
For each endpoint, generate ranked attack hypotheses based on:
- HTTP method and path semantics (e.g. /admin/ → broken auth, /search?q= → SQLi/XSS)
- Parameter names and inferred types
- Response patterns and status codes
- Technology stack signals

For each hypothesis, assess:
- Which attack module should run (sqli, xss, broken_auth, api_leak, ssrf, idor, path_traversal, ssti, open_redirect)
- Which parameter to target (or None for the endpoint itself)
- A confidence score 0.0-1.0 that this endpoint is vulnerable to this attack
- The reasoning behind the score
- A suggested starting payload if applicable

Be specific and actionable. Prioritize endpoints with dynamic parameters, user input, 
database interactions, or authentication logic. Do not waste cycles on static assets."""


@dataclass
class Hypothesis:
    endpoint: Endpoint
    attack_module: str
    target_parameter: Optional[str]
    confidence: float
    reasoning: str
    suggested_payload: Optional[str] = None
    priority: int = 0           # lower = higher priority


class HypothesisGenerator:
    def __init__(self, config: AgentConfig, llm: LLMClient):
        self.config = config
        self.llm = llm

    def _endpoint_summary(self, endpoint: Endpoint) -> str:
        lines = [
            f"URL: {endpoint.url}",
            f"Method: {endpoint.method}",
        ]
        if endpoint.parameters:
            param_list = ", ".join(
                f"{p.name} ({p.location}, {p.inferred_type or 'string'})"
                for p in endpoint.parameters
            )
            lines.append(f"Parameters: {param_list}")
        if endpoint.content_type:
            lines.append(f"Content-Type: {endpoint.content_type}")
        if endpoint.response_code:
            lines.append(f"Response code: {endpoint.response_code}")
        if endpoint.technologies:
            lines.append(f"Technologies: {', '.join(endpoint.technologies)}")
        if endpoint.requires_auth:
            lines.append("Requires auth: yes")
        return "\n".join(lines)

    def generate_for_endpoint(self, endpoint: Endpoint) -> list[Hypothesis]:
        """Ask the LLM for ranked attack hypotheses for a single endpoint."""
        summary = self._endpoint_summary(endpoint)

        user_prompt = f"""Analyze this endpoint and generate up to {self.config.max_hypotheses_per_endpoint} 
ranked attack hypotheses. Return a JSON array.

Endpoint:
{summary}

JSON schema for each hypothesis:
{{
  "attack_module": "sqli" | "xss" | "broken_auth" | "api_leak" | "ssrf" | "idor" | "path_traversal" | "ssti" | "open_redirect",
  "target_parameter": "param_name or null",
  "confidence": 0.0-1.0,
  "reasoning": "one sentence explanation",
  "suggested_payload": "example payload or null"
}}

Return only the JSON array, no other text."""

        raw = self.llm.complete_json(HYPOTHESIS_SYSTEM_PROMPT, user_prompt)
        if not isinstance(raw, list):
            return []

        hypotheses = []
        for i, item in enumerate(raw):
            try:
                h = Hypothesis(
                    endpoint=endpoint,
                    attack_module=item.get("attack_module", ""),
                    target_parameter=item.get("target_parameter"),
                    confidence=float(item.get("confidence", 0.5)),
                    reasoning=item.get("reasoning", ""),
                    suggested_payload=item.get("suggested_payload"),
                    priority=i,
                )
                if h.attack_module in self.config.enabled_modules:
                    hypotheses.append(h)
            except Exception as e:
                logger.debug(f"[hypothesis] Parse error: {e}")

        # Filter below confidence threshold
        hypotheses = [
            h for h in hypotheses
            if h.confidence >= self.config.min_confidence_to_report * 0.5
            # Use lower threshold here — module execution is the real filter
        ]

        logger.debug(
            f"[hypothesis] {endpoint.method} {endpoint.path} → "
            f"{len(hypotheses)} hypotheses"
        )
        return hypotheses

    def generate_for_target(self, target: Target) -> list[Hypothesis]:
        """
        Generate hypotheses for all endpoints.
        Groups low-value endpoints to save LLM calls.
        """
        all_hypotheses: list[Hypothesis] = []

        # Score endpoints by interest level
        def interest_score(ep: Endpoint) -> int:
            score = 0
            path = ep.path.lower()
            if ep.parameters:
                score += len(ep.parameters) * 3
            if ep.method in ("POST", "PUT", "PATCH", "DELETE"):
                score += 5
            if any(k in path for k in ("admin", "user", "auth", "login", "api", "search")):
                score += 4
            if any(k in path for k in ("upload", "file", "redirect", "url", "path")):
                score += 6
            if ep.response_code and ep.response_code < 300:
                score += 2
            return score

        sorted_endpoints = sorted(target.endpoints, key=interest_score, reverse=True)

        # Scope to specific endpoint if this is a targeted re-scan
        if self.config.scope_endpoint:
            sorted_endpoints = [
                e for e in sorted_endpoints
                if self.config.scope_endpoint in e.url
            ]

        for endpoint in sorted_endpoints:
            if not endpoint.in_scope:
                continue
            hypotheses = self.generate_for_endpoint(endpoint)
            all_hypotheses.extend(hypotheses)

        # Sort all by confidence descending
        all_hypotheses.sort(key=lambda h: h.confidence, reverse=True)
        logger.info(f"[hypothesis] Total hypotheses: {len(all_hypotheses)}")
        return all_hypotheses
