"""
Attack Planner

The main reasoning loop. Goes beyond single-endpoint testing:
  - Chains findings together (e.g. API leak → IDOR → auth bypass)
  - Adapts the attack plan as findings come in
  - Identifies multi-step attack paths
  - Scores overall attack surface risk
"""
import logging
from dataclasses import dataclass, field
from typing import Optional

from core.models import Finding
from core.target import Target
from reasoning.llm import LLMClient
from reasoning.hypotheses import Hypothesis

logger = logging.getLogger(__name__)

PLANNER_SYSTEM = """You are an expert red team operator planning a penetration test.
You receive a list of confirmed findings and the remaining untested hypotheses.
Your job is to:
1. Identify attack chains: combinations of findings that together enable a more severe exploit
2. Re-prioritize untested hypotheses based on confirmed findings
3. Suggest new hypotheses that weren't in the original plan
4. Assess overall risk level

Be specific about which findings chain together and why."""


@dataclass
class AttackChain:
    steps: list[str]                    # finding IDs or hypothesis descriptions
    combined_severity: str              # critical | high | medium | low
    narrative: str                      # plain-English attack story
    requires_findings: list[str] = field(default_factory=list)


class AttackPlanner:
    def __init__(self, llm: LLMClient):
        self.llm = llm

    def replan(
        self,
        confirmed_findings: list[Finding],
        remaining_hypotheses: list[Hypothesis],
        target: Target,
    ) -> tuple[list[Hypothesis], list[AttackChain]]:
        """
        After a batch of modules run, re-assess:
          - Re-order remaining hypotheses based on what was found
          - Identify attack chains
        Returns (re-prioritized hypotheses, detected chains).
        """
        if not confirmed_findings:
            return remaining_hypotheses, []

        findings_summary = "\n".join([
            f"- [{f.vuln_type.upper()}] {f.endpoint} ({f.parameter or 'no param'}): "
            f"{f.title} (confidence={f.confidence:.2f})"
            for f in confirmed_findings
        ])

        hypotheses_summary = "\n".join([
            f"- [{h.attack_module}] {h.endpoint.url} param={h.target_parameter} "
            f"(confidence={h.confidence:.2f})"
            for h in remaining_hypotheses[:20]  # cap for token budget
        ])

        user_prompt = f"""Confirmed findings so far:
{findings_summary}

Remaining untested hypotheses (top 20):
{hypotheses_summary}

1. Identify any attack chains from confirmed findings. Format as JSON array under "chains".
2. List hypothesis indices that should be promoted to the top of the queue (0-indexed). Format as JSON array under "promote".
3. List any new hypotheses to add. Format as JSON array under "new_hypotheses" using the same schema as before.

Return JSON:
{{
  "chains": [
    {{
      "steps": ["finding or hypothesis description"],
      "combined_severity": "critical|high|medium|low",
      "narrative": "plain English attack story",
      "requires_findings": ["vuln_type strings"]
    }}
  ],
  "promote": [0, 3, 7],
  "new_hypotheses": [
    {{
      "endpoint_url": "url",
      "attack_module": "module",
      "target_parameter": "param or null",
      "confidence": 0.0,
      "reasoning": "why",
      "suggested_payload": "payload or null"
    }}
  ]
}}"""

        result = self.llm.complete_json(PLANNER_SYSTEM, user_prompt)
        if not isinstance(result, dict):
            return remaining_hypotheses, []

        # Re-prioritize
        promote_indices = result.get("promote", [])
        if promote_indices:
            promoted = [remaining_hypotheses[i] for i in promote_indices
                        if i < len(remaining_hypotheses)]
            rest = [h for i, h in enumerate(remaining_hypotheses)
                    if i not in promote_indices]
            remaining_hypotheses = promoted + rest

        # Parse attack chains
        chains = []
        for c in result.get("chains", []):
            try:
                chains.append(AttackChain(
                    steps=c.get("steps", []),
                    combined_severity=c.get("combined_severity", "medium"),
                    narrative=c.get("narrative", ""),
                    requires_findings=c.get("requires_findings", []),
                ))
            except Exception:
                pass

        if chains:
            logger.info(f"[planner] {len(chains)} attack chains identified")
            for chain in chains:
                logger.info(f"  [{chain.combined_severity.upper()}] {chain.narrative}")

        return remaining_hypotheses, chains
