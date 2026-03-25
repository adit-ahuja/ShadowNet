"""
Sandbox Manager
Responsible for the full lifecycle of isolated Docker containers:
  - Creates a private network per scan
  - Spins up a cloned target mirror
  - Runs the Dev 1 agent container against the mirror (never the live app)
  - Enforces CPU/memory/time limits
  - Collects metrics on teardown
"""
import asyncio
import logging
import uuid
from contextlib import asynccontextmanager
from dataclasses import dataclass
from typing import Optional

import docker
from docker.errors import DockerException, NotFound
from docker.models.containers import Container
from docker.models.networks import Network

from core.config import get_settings

logger = logging.getLogger(__name__)
settings = get_settings()


@dataclass
class SandboxResult:
    container_id: str
    network_id: str
    exit_code: int
    stdout: str
    stderr: str
    duration_seconds: float
    cpu_seconds: float
    memory_peak_mb: float


@dataclass
class SandboxSpec:
    scan_id: uuid.UUID
    target_url: str
    agent_image: str = settings.AGENT_IMAGE
    scope_endpoint: Optional[str] = None
    scope_modules: Optional[list[str]] = None
    scope_payload_hint: Optional[str] = None
    timeout_seconds: int = settings.SANDBOX_TIMEOUT_SECONDS


class SandboxManager:
    def __init__(self):
        self._client = docker.from_env()

    def _network_name(self, scan_id: uuid.UUID) -> str:
        return f"shadownet-scan-{str(scan_id)[:8]}"

    def _container_name(self, scan_id: uuid.UUID, role: str) -> str:
        return f"shadownet-{role}-{str(scan_id)[:8]}"

    def _create_isolated_network(self, scan_id: uuid.UUID) -> Network:
        """Create a private bridge network. No external connectivity."""
        name = self._network_name(scan_id)
        network = self._client.networks.create(
            name=name,
            driver="bridge",
            internal=True,   # blocks all external routing
            options={"com.docker.network.bridge.enable_icc": "true"},
            labels={"shadownet.scan_id": str(scan_id)},
        )
        logger.info(f"[sandbox] Created network {name} (id={network.id[:12]})")
        return network

    def _start_target_mirror(
        self, scan_id: uuid.UUID, target_url: str, network: Network
    ) -> Container:
        """
        Pull the target's Docker image (or use a pre-baked test mirror).
        In production this would pull from a registry; here we use a simple
        HTTP echo / proxy container that replays the real app's behaviour.
        """
        container = self._client.containers.run(
            image="shadownet-target-mirror:latest",  # built from platform/docker/target-mirror/
            name=self._container_name(scan_id, "target"),
            environment={"TARGET_URL": target_url},
            network=network.name,
            detach=True,
            remove=False,
            labels={"shadownet.scan_id": str(scan_id), "shadownet.role": "target"},
            mem_limit="256m",
            nano_cpus=int(0.25 * 1e9),
        )
        logger.info(f"[sandbox] Target mirror started (container={container.id[:12]})")
        return container

    def _build_agent_env(self, spec: SandboxSpec, target_alias: str) -> dict:
        env = {
            "SHADOWNET_TARGET_URL": f"http://{target_alias}:8080",
            "SHADOWNET_SCAN_ID": str(spec.scan_id),
            "SHADOWNET_OUTPUT_DIR": "/output",
        }
        if spec.scope_endpoint:
            env["SHADOWNET_SCOPE_ENDPOINT"] = spec.scope_endpoint
        if spec.scope_modules:
            env["SHADOWNET_SCOPE_MODULES"] = ",".join(spec.scope_modules)
        if spec.scope_payload_hint:
            env["SHADOWNET_SCOPE_PAYLOAD_HINT"] = spec.scope_payload_hint
        return env

    def _collect_stats(self, container: Container) -> tuple[float, float]:
        """Read final CPU and memory stats from Docker stats API."""
        try:
            stats = container.stats(stream=False)
            cpu_delta = (
                stats["cpu_stats"]["cpu_usage"]["total_usage"]
                - stats["precpu_stats"]["cpu_usage"]["total_usage"]
            )
            cpu_seconds = cpu_delta / 1e9
            memory_peak_mb = stats["memory_stats"].get("max_usage", 0) / (1024 * 1024)
            return cpu_seconds, memory_peak_mb
        except Exception as e:
            logger.warning(f"[sandbox] Could not collect stats: {e}")
            return 0.0, 0.0

    async def run(self, spec: SandboxSpec) -> SandboxResult:
        """
        Full sandbox lifecycle:
        1. Create isolated network
        2. Start target mirror
        3. Run agent against mirror
        4. Collect output
        5. Tear everything down
        """
        network: Optional[Network] = None
        target_container: Optional[Container] = None
        agent_container: Optional[Container] = None
        import time

        start = time.monotonic()

        try:
            network = self._create_isolated_network(spec.scan_id)
            target_alias = self._container_name(spec.scan_id, "target")
            target_container = self._start_target_mirror(spec.scan_id, spec.target_url, network)

            # Give target mirror a moment to start
            await asyncio.sleep(2)

            env = self._build_agent_env(spec, target_alias)
            agent_container = self._client.containers.run(
                image=spec.agent_image,
                name=self._container_name(spec.scan_id, "agent"),
                environment=env,
                network=network.name,
                detach=True,
                remove=False,
                labels={"shadownet.scan_id": str(spec.scan_id), "shadownet.role": "agent"},
                mem_limit=settings.SANDBOX_MEMORY_LIMIT,
                nano_cpus=int(settings.SANDBOX_CPU_LIMIT * 1e9),
                read_only=False,
                volumes={
                    f"shadownet-output-{spec.scan_id}": {"bind": "/output", "mode": "rw"}
                },
            )

            logger.info(f"[sandbox] Agent started (container={agent_container.id[:12]})")

            # Wait for agent to finish with timeout
            loop = asyncio.get_event_loop()
            try:
                result = await asyncio.wait_for(
                    loop.run_in_executor(None, lambda: agent_container.wait()),
                    timeout=spec.timeout_seconds,
                )
                exit_code = result["StatusCode"]
            except asyncio.TimeoutError:
                logger.warning(f"[sandbox] Scan {spec.scan_id} timed out — killing agent")
                agent_container.kill()
                exit_code = -1

            duration = time.monotonic() - start
            stdout = agent_container.logs(stdout=True, stderr=False).decode("utf-8", errors="replace")
            stderr = agent_container.logs(stdout=False, stderr=True).decode("utf-8", errors="replace")
            cpu_seconds, memory_peak_mb = self._collect_stats(agent_container)

            return SandboxResult(
                container_id=agent_container.id,
                network_id=network.id,
                exit_code=exit_code,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=duration,
                cpu_seconds=cpu_seconds,
                memory_peak_mb=memory_peak_mb,
            )

        except DockerException as e:
            logger.error(f"[sandbox] Docker error for scan {spec.scan_id}: {e}")
            raise
        finally:
            await self._teardown(network, target_container, agent_container, spec.scan_id)

    async def _teardown(
        self,
        network: Optional[Network],
        target: Optional[Container],
        agent: Optional[Container],
        scan_id: uuid.UUID,
    ):
        loop = asyncio.get_event_loop()

        for container in [agent, target]:
            if container:
                try:
                    await loop.run_in_executor(None, lambda c=container: c.remove(force=True))
                    logger.info(f"[sandbox] Removed container {container.id[:12]}")
                except NotFound:
                    pass
                except Exception as e:
                    logger.warning(f"[sandbox] Could not remove container: {e}")

        if network:
            try:
                await loop.run_in_executor(None, network.remove)
                logger.info(f"[sandbox] Removed network {network.name}")
            except Exception as e:
                logger.warning(f"[sandbox] Could not remove network: {e}")

        # Clean up named volume
        try:
            vol = self._client.volumes.get(f"shadownet-output-{scan_id}")
            await loop.run_in_executor(None, vol.remove)
        except Exception:
            pass


# Module-level singleton
_sandbox_manager: Optional[SandboxManager] = None


def get_sandbox_manager() -> SandboxManager:
    global _sandbox_manager
    if _sandbox_manager is None:
        _sandbox_manager = SandboxManager()
    return _sandbox_manager
