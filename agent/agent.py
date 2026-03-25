"""
ShadowNet Agent — Main Entrypoint

Pipeline:
  1. Load config from env
  2. Authenticate (if credentials provided)
  3. Crawl: HTTP spider + JS renderer
  4. Generate attack hypotheses (LLM)
  5. Execute exploit modules (parallel workers)
  6. Re-plan after each batch (LLM attack chaining)
  7. Verify findings (false positive filter)
  8. Emit NDJSON output + patch files
  9. Print SUMMARY line
"""
import asyncio
import concurrent.futures
import logging
import sys
import time
from typing import Optional

from core.config import AgentConfig
from core.models import Finding
from core.target import Target
from crawler.spider import Spider
from crawler.js_renderer import JSRenderer
from crawler.auth import AuthManager
from reasoning.llm import LLMClient
from reasoning.hypotheses import HypothesisGenerator, Hypothesis
from reasoning.planner import AttackPlanner
from modules.sqli import SQLiModule
from modules.xss import XSSModule
from modules.broken_auth import BrokenAuthModule
from modules.api_leak import APILeakModule
from modules.extras import SSRFModule, IDORModule, PathTraversalModule, SSTIModule, OpenRedirectModule
from modules.base import BaseModule, ExploitResult
from regression.confidence import FalsePositiveFilter, ConfidenceScorer
from output.formatter import OutputFormatter, PatchGenerator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    stream=sys.stderr,  # all logs go to stderr; only findings go to stdout
)
logger = logging.getLogger("shadownet.agent")

MODULE_REGISTRY: dict[str, type[BaseModule]] = {
    "sqli": SQLiModule,
    "xss": XSSModule,
    "broken_auth": BrokenAuthModule,
    "api_leak": APILeakModule,
    "ssrf": SSRFModule,
    "idor": IDORModule,
    "path_traversal": PathTraversalModule,
    "ssti": SSTIModule,
    "open_redirect": OpenRedirectModule,
}

# Re-plan after every N modules complete
REPLAN_BATCH_SIZE = 10


class ShadowNetAgent:
    def __init__(self, config: AgentConfig):
        self.config = config
        self.llm = LLMClient(config)
        self.formatter = OutputFormatter(config)
        self.patcher = PatchGenerator()
        self.fp_filter = FalsePositiveFilter(config)
        self.scorer = ConfidenceScorer()
        self._all_findings: list[Finding] = []
        self._total_requests = 0
        self._modules_run: set[str] = set()

    def _get_module(self, name: str) -> Optional[BaseModule]:
        cls = MODULE_REGISTRY.get(name)
        if cls:
            return cls(self.config)
        logger.warning(f"[agent] Unknown module: {name}")
        return None

    async def _crawl(self) -> Target:
        logger.info(f"[agent] Starting crawl of {self.config.target_url}")
        spider = Spider(self.config)
        target = await spider.crawl()

        if self.config.js_rendering:
            renderer = JSRenderer(self.config)
            target = await renderer.render_and_discover(target)

        logger.info(f"[agent] Discovered {len(target.endpoints)} endpoints")
        return target

    async def _authenticate(self, target: Target) -> AuthManager:
        auth = AuthManager(self.config)
        await auth.authenticate(target)
        return auth

    def _run_hypothesis(self, hypothesis: Hypothesis) -> ExploitResult:
        """Execute a single hypothesis in a thread pool worker."""
        module = self._get_module(hypothesis.attack_module)
        if not module:
            return ExploitResult()
        self._modules_run.add(hypothesis.attack_module)
        try:
            result = module.run(hypothesis)
            self._total_requests += result.requests_fired
            return result
        except Exception as e:
            logger.warning(
                f"[agent] Module {hypothesis.attack_module} error on "
                f"{hypothesis.endpoint.url}: {e}"
            )
            return ExploitResult()

    def _process_result(self, result: ExploitResult) -> Optional[Finding]:
        """Verify, score, emit, and patch a finding."""
        if not result.finding:
            return None

        finding = result.finding
        if finding.confidence < self.config.min_confidence_to_report:
            return None

        verified = self.fp_filter.verify(finding)
        if not verified:
            return None

        scored = self.scorer.score(verified)
        if scored.confidence < self.config.min_confidence_to_report:
            return None

        # Emit to stdout (Dev 2 reads this)
        self.formatter.emit(scored)

        # Write patch file if generator can produce one
        patch = self.patcher.generate(scored)
        if patch:
            self.formatter.write_patch(scored, patch)

        self._all_findings.append(scored)
        return scored

    def run(self):
        start_time = time.time()
        logger.info(f"[agent] ShadowNet Agent starting — scan {self.config.scan_id}")
        logger.info(f"[agent] Contract version: {self.config.CONTRACT_VERSION if hasattr(self.config, 'CONTRACT_VERSION') else '1.0'}")

        # Phase 1: Crawl
        target = asyncio.run(self._crawl())
        auth = asyncio.run(self._authenticate(target))

        # Phase 2: Generate hypotheses
        hyp_gen = HypothesisGenerator(self.config, self.llm)
        hypotheses = hyp_gen.generate_for_target(target)
        logger.info(f"[agent] {len(hypotheses)} hypotheses generated")

        planner = AttackPlanner(self.llm)

        # Phase 3: Execute in parallel with periodic re-planning
        with concurrent.futures.ThreadPoolExecutor(
            max_workers=self.config.module_workers
        ) as executor:
            batch: list[Hypothesis] = []
            pending_futures: dict[concurrent.futures.Future, Hypothesis] = {}

            def submit_batch(hyps: list[Hypothesis]):
                for h in hyps:
                    f = executor.submit(self._run_hypothesis, h)
                    pending_futures[f] = h

            # Submit first batch
            batch = hypotheses[:REPLAN_BATCH_SIZE]
            remaining = hypotheses[REPLAN_BATCH_SIZE:]
            submit_batch(batch)

            completed_count = 0
            while pending_futures:
                done, _ = concurrent.futures.wait(
                    list(pending_futures.keys()),
                    timeout=5,
                    return_when=concurrent.futures.FIRST_COMPLETED,
                )
                for future in done:
                    pending_futures.pop(future, None)
                    try:
                        result = future.result()
                        self._process_result(result)
                    except Exception as e:
                        logger.warning(f"[agent] Future error: {e}")
                    completed_count += 1

                # Re-plan every REPLAN_BATCH_SIZE completions
                if completed_count % REPLAN_BATCH_SIZE == 0 and remaining:
                    logger.info(f"[agent] Replanning — {len(self._all_findings)} findings so far")
                    remaining, chains = planner.replan(
                        self._all_findings, remaining, target
                    )
                    next_batch = remaining[:REPLAN_BATCH_SIZE]
                    remaining = remaining[REPLAN_BATCH_SIZE:]
                    submit_batch(next_batch)

        # Phase 4: Final summary
        self.formatter.emit_summary(
            modules_run=list(self._modules_run),
            http_requests=self._total_requests,
            start_time=start_time,
        )
        logger.info(
            f"[agent] Done — {len(self._all_findings)} findings, "
            f"{self._total_requests} requests, "
            f"{int(time.time() - start_time)}s"
        )


def main():
    try:
        config = AgentConfig.from_env()
    except KeyError as e:
        logger.error(f"[agent] Missing required env var: {e}")
        sys.exit(1)
    except RuntimeError as e:
        logger.error(f"[agent] Config error: {e}")
        sys.exit(1)

    agent = ShadowNetAgent(config)
    agent.run()


if __name__ == "__main__":
    main()
