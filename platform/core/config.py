from pydantic_settings import BaseSettings
from typing import Optional
from functools import lru_cache


class Settings(BaseSettings):
    # App
    APP_NAME: str = "ShadowNet Platform"
    DEBUG: bool = False
    SECRET_KEY: str = "change-me-in-production"

    # Database
    DATABASE_URL: str = "postgresql+asyncpg://shadownet:shadownet@localhost:5432/shadownet"
    DATABASE_POOL_SIZE: int = 10

    # Redis / Celery
    REDIS_URL: str = "redis://localhost:6379/0"
    CELERY_BROKER_URL: str = "redis://localhost:6379/0"
    CELERY_RESULT_BACKEND: str = "redis://localhost:6379/1"

    # Docker sandbox
    SANDBOX_NETWORK: str = "shadownet-isolated"
    SANDBOX_CPU_LIMIT: float = 0.5
    SANDBOX_MEMORY_LIMIT: str = "512m"
    SANDBOX_TIMEOUT_SECONDS: int = 3600
    AGENT_IMAGE: str = "shadownet-agent:latest"

    # GitHub
    GITHUB_TOKEN: Optional[str] = None
    GITHUB_APP_ID: Optional[str] = None
    GITHUB_APP_PRIVATE_KEY: Optional[str] = None

    # Reports
    REPORTS_DIR: str = "/tmp/shadownet/reports"
    REPORT_LOGO_PATH: Optional[str] = None

    # CI/CD gate defaults
    DEFAULT_FAIL_SEVERITY: str = "high"   # critical | high | medium | low
    ALLOW_OVERRIDE: bool = True

    # Notifications
    SLACK_WEBHOOK_URL: Optional[str] = None
    PAGERDUTY_ROUTING_KEY: Optional[str] = None
    DEFAULT_WEBHOOK_URLS: list[str] = []

    # Scheduler
    NIGHTLY_SCAN_CRON: str = "0 2 * * *"   # 2 AM daily
    SCHEDULER_ENABLED: bool = True

    # Re-scan loop
    AUTO_RESCAN_ON_FIX: bool = True
    RESCAN_DELAY_SECONDS: int = 300

    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    return Settings()
