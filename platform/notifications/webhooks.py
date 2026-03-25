"""
Notification Layer

Dispatches finding alerts to:
  - Slack (colored severity attachments)
  - PagerDuty (critical-only incidents)
  - Jira (creates a ticket per finding)
  - Generic webhooks (HMAC-signed JSON POST)

Severity routing:
  - Critical → PagerDuty + Slack + Jira (immediate)
  - High     → Slack + Jira
  - Medium   → Slack (if configured)
  - Low/Info → skipped unless explicitly subscribed
"""
import hashlib
import hmac
import json
import logging
import time
import uuid
from typing import Optional

import httpx

from core.config import get_settings
from core.models import Finding, Severity, WebhookSubscription

logger = logging.getLogger(__name__)
settings = get_settings()

SEVERITY_COLORS = {
    Severity.CRITICAL: "#b60205",
    Severity.HIGH: "#d93f0b",
    Severity.MEDIUM: "#e4e669",
    Severity.LOW: "#0075ca",
    Severity.INFO: "#cfd3d7",
}

SEVERITY_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]


def _severity_gte(a: Severity, b: Severity) -> bool:
    return SEVERITY_ORDER.index(a) <= SEVERITY_ORDER.index(b)


def _sign_payload(payload: bytes, secret: str) -> str:
    return hmac.new(secret.encode(), payload, hashlib.sha256).hexdigest()


async def _post(client: httpx.AsyncClient, url: str, payload: dict, secret: Optional[str] = None):
    body = json.dumps(payload).encode()
    headers = {"Content-Type": "application/json"}
    if secret:
        headers["X-ShadowNet-Signature"] = _sign_payload(body, secret)
    try:
        resp = await client.post(url, content=body, headers=headers, timeout=10)
        resp.raise_for_status()
    except Exception as e:
        logger.warning(f"[notify] POST to {url} failed: {e}")


async def send_slack(finding: Finding, target_name: str, report_url: Optional[str] = None):
    url = settings.SLACK_WEBHOOK_URL
    if not url:
        return

    color = SEVERITY_COLORS.get(finding.severity, "#cfd3d7")
    payload = {
        "attachments": [{
            "color": color,
            "title": f"🔐 {finding.severity.value.upper() if finding.severity else ''}: {finding.title}",
            "title_link": report_url or "",
            "fields": [
                {"title": "Target", "value": target_name, "short": True},
                {"title": "CVSS", "value": f"{finding.cvss_score:.1f}" if finding.cvss_score else "N/A", "short": True},
                {"title": "Endpoint", "value": f"`{finding.endpoint}`", "short": False},
                {"title": "Type", "value": finding.vuln_type.value.upper(), "short": True},
                {"title": "Finding ID", "value": str(finding.id)[:8], "short": True},
            ],
            "footer": "ShadowNet Platform",
            "ts": int(time.time()),
        }]
    }

    async with httpx.AsyncClient() as client:
        await _post(client, url, payload)
    logger.info(f"[notify] Slack alert sent for finding {finding.id}")


async def send_pagerduty(finding: Finding, target_name: str):
    key = settings.PAGERDUTY_ROUTING_KEY
    if not key:
        return
    if not finding.severity or finding.severity != Severity.CRITICAL:
        return

    payload = {
        "routing_key": key,
        "event_action": "trigger",
        "dedup_key": f"shadownet-{finding.fingerprint or str(finding.id)}",
        "payload": {
            "summary": f"[ShadowNet CRITICAL] {finding.title} on {target_name}",
            "severity": "critical",
            "source": target_name,
            "component": finding.endpoint,
            "custom_details": {
                "vuln_type": finding.vuln_type.value,
                "cvss_score": finding.cvss_score,
                "endpoint": finding.endpoint,
                "finding_id": str(finding.id),
            },
        },
    }

    async with httpx.AsyncClient() as client:
        await _post(client, "https://events.pagerduty.com/v2/enqueue", payload)
    logger.info(f"[notify] PagerDuty incident triggered for finding {finding.id}")


async def send_generic_webhook(
    finding: Finding,
    target_name: str,
    webhook_url: str,
    secret: Optional[str] = None,
    report_url: Optional[str] = None,
):
    payload = {
        "event": "finding.new",
        "finding_id": str(finding.id),
        "target": target_name,
        "vuln_type": finding.vuln_type.value,
        "severity": finding.severity.value if finding.severity else None,
        "cvss_score": finding.cvss_score,
        "cvss_vector": finding.cvss_vector,
        "title": finding.title,
        "endpoint": finding.endpoint,
        "parameter": finding.parameter,
        "status": finding.status.value,
        "fix_pr_url": finding.fix_pr_url,
        "report_url": report_url,
        "timestamp": int(time.time()),
    }
    async with httpx.AsyncClient() as client:
        await _post(client, webhook_url, payload, secret)
    logger.info(f"[notify] Webhook dispatched to {webhook_url}")


async def dispatch_finding_notifications(
    finding: Finding,
    target_name: str,
    subscriptions: list[WebhookSubscription],
    report_url: Optional[str] = None,
):
    """Main entrypoint. Call once per confirmed finding after ingest."""
    if finding.severity is None:
        return

    # Built-in channels
    await send_slack(finding, target_name, report_url)
    await send_pagerduty(finding, target_name)

    # Per-target webhook subscriptions
    for sub in subscriptions:
        if not sub.enabled:
            continue
        min_sev = Severity(sub.min_severity)
        if not _severity_gte(finding.severity, min_sev):
            continue

        if sub.provider == "slack":
            async with httpx.AsyncClient() as client:
                color = SEVERITY_COLORS.get(finding.severity, "#cfd3d7")
                await _post(client, sub.url, {
                    "attachments": [{"color": color, "title": finding.title, "text": finding.endpoint}]
                }, sub.secret)
        elif sub.provider == "pagerduty":
            await send_pagerduty(finding, target_name)
        elif sub.provider == "jira":
            await _create_jira_ticket(finding, target_name, sub)
        else:
            await send_generic_webhook(finding, target_name, sub.url, sub.secret, report_url)


async def _create_jira_ticket(
    finding: Finding, target_name: str, sub: WebhookSubscription
):
    """
    POST to Jira REST API. sub.url should be the Jira project create-issue URL.
    sub.secret should be "email:api_token" base64-encoded.
    """
    import base64
    if not sub.secret:
        logger.warning("[notify] Jira subscription missing secret (email:api_token)")
        return

    credentials = base64.b64encode(sub.secret.encode()).decode()
    jira_priority = {
        Severity.CRITICAL: "Highest",
        Severity.HIGH: "High",
        Severity.MEDIUM: "Medium",
        Severity.LOW: "Low",
    }.get(finding.severity, "Low")

    payload = {
        "fields": {
            "summary": f"[ShadowNet] {finding.severity.value.upper() if finding.severity else ''}: {finding.title}",
            "description": {
                "type": "doc",
                "version": 1,
                "content": [{
                    "type": "paragraph",
                    "content": [{"type": "text", "text": finding.description or finding.title}]
                }]
            },
            "priority": {"name": jira_priority},
            "labels": ["security", "shadownet", finding.vuln_type.value],
        }
    }
    headers = {
        "Authorization": f"Basic {credentials}",
        "Content-Type": "application/json",
    }
    async with httpx.AsyncClient() as client:
        try:
            resp = await client.post(sub.url, json=payload, headers=headers, timeout=10)
            resp.raise_for_status()
            logger.info(f"[notify] Jira ticket created: {resp.json().get('key')}")
        except Exception as e:
            logger.warning(f"[notify] Jira ticket creation failed: {e}")
