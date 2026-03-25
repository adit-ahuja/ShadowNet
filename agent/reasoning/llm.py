"""
LLM Client

Thin wrapper around the Anthropic API.
All calls go through here so we can:
  - Enforce token budgets
  - Add retry logic
  - Log prompts/responses for debugging
  - Switch models without touching call sites
"""
import asyncio
import json
import logging
from typing import Optional

import anthropic

from core.config import AgentConfig

logger = logging.getLogger(__name__)


class LLMClient:
    def __init__(self, config: AgentConfig):
        self.config = config
        self._client = anthropic.Anthropic(api_key=config.anthropic_api_key)

    def complete(
        self,
        system: str,
        user: str,
        max_tokens: Optional[int] = None,
        json_mode: bool = False,
    ) -> str:
        """
        Synchronous completion — used inside Celery worker context.
        Returns the text content of the first text block.
        """
        system_prompt = system
        if json_mode:
            system_prompt += "\n\nIMPORTANT: Respond ONLY with valid JSON. No preamble, no markdown, no explanation."

        for attempt in range(3):
            try:
                resp = self._client.messages.create(
                    model=self.config.llm_model,
                    max_tokens=max_tokens or self.config.llm_max_tokens,
                    system=system_prompt,
                    messages=[{"role": "user", "content": user}],
                )
                text = "".join(
                    block.text for block in resp.content if block.type == "text"
                )
                if json_mode:
                    text = text.strip()
                    # Strip markdown fences if model added them despite instruction
                    if text.startswith("```"):
                        text = text.split("\n", 1)[1].rsplit("```", 1)[0].strip()
                return text
            except anthropic.RateLimitError:
                wait = 2 ** attempt
                logger.warning(f"[llm] Rate limited — waiting {wait}s")
                import time; time.sleep(wait)
            except Exception as e:
                logger.error(f"[llm] API error (attempt {attempt+1}): {e}")
                if attempt == 2:
                    raise
        return ""

    def complete_json(self, system: str, user: str, max_tokens: Optional[int] = None) -> dict | list:
        """Complete and parse JSON. Returns empty dict on parse failure."""
        text = self.complete(system, user, max_tokens, json_mode=True)
        try:
            return json.loads(text)
        except json.JSONDecodeError as e:
            logger.warning(f"[llm] JSON parse failed: {e} — raw: {text[:200]}")
            return {}
