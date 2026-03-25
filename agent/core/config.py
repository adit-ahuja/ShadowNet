import os
from dataclasses import dataclass, field
from typing import Optional

CONTRACT_VERSION = "1.0"


@dataclass
class AgentConfig:
    # Injected by Dev 2's sandbox manager
    target_url: str = ""
    scan_id: str = ""
    output_dir: str = "/output"

    # Scoped re-scan params (targeted mode)
    scope_endpoint: Optional[str] = None
    scope_modules: Optional[list[str]] = None
    scope_payload_hint: Optional[str] = None

    # LLM
    anthropic_api_key: str = ""
    llm_model: str = "claude-opus-4-20250514"
    llm_max_tokens: int = 4096
    max_hypotheses_per_endpoint: int = 5

    # Crawler
    max_depth: int = 4
    max_pages: int = 200
    request_timeout: int = 15
    crawl_delay_ms: int = 100
    js_rendering: bool = True
    follow_subdomains: bool = False
    user_agent: str = "ShadowNet-Agent/1.0 (Security Research)"

    # Auth
    auth_username: Optional[str] = None
    auth_password: Optional[str] = None
    auth_token: Optional[str] = None
    auth_login_url: Optional[str] = None

    # Concurrency
    module_workers: int = 4
    crawler_workers: int = 8

    # Confidence thresholds
    min_confidence_to_report: float = 0.6
    false_positive_retries: int = 2

    # Which modules to run (all by default)
    enabled_modules: list[str] = field(default_factory=lambda: [
        "sqli", "xss", "broken_auth", "api_leak",
        "ssrf", "idor", "path_traversal", "ssti", "open_redirect"
    ])

    @classmethod
    def from_env(cls) -> "AgentConfig":
        cfg = cls()
        cfg.target_url          = os.environ["SHADOWNET_TARGET_URL"]
        cfg.scan_id             = os.environ["SHADOWNET_SCAN_ID"]
        cfg.output_dir          = os.environ.get("SHADOWNET_OUTPUT_DIR", "/output")
        cfg.scope_endpoint      = os.environ.get("SHADOWNET_SCOPE_ENDPOINT")
        cfg.scope_payload_hint  = os.environ.get("SHADOWNET_SCOPE_PAYLOAD_HINT")
        cfg.anthropic_api_key   = os.environ.get("ANTHROPIC_API_KEY", "")

        raw_modules = os.environ.get("SHADOWNET_SCOPE_MODULES")
        if raw_modules:
            cfg.scope_modules   = [m.strip() for m in raw_modules.split(",")]
            cfg.enabled_modules = cfg.scope_modules

        cfg.auth_username  = os.environ.get("SHADOWNET_AUTH_USERNAME")
        cfg.auth_password  = os.environ.get("SHADOWNET_AUTH_PASSWORD")
        cfg.auth_token     = os.environ.get("SHADOWNET_AUTH_TOKEN")
        cfg.auth_login_url = os.environ.get("SHADOWNET_AUTH_LOGIN_URL")

        # Validate contract version
        incoming_version = os.environ.get("SHADOWNET_CONTRACT_VERSION", CONTRACT_VERSION)
        if incoming_version != CONTRACT_VERSION:
            raise RuntimeError(
                f"Contract version mismatch: agent={CONTRACT_VERSION}, "
                f"platform={incoming_version}"
            )
        return cfg
