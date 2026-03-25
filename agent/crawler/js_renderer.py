"""
JS Renderer

Uses Playwright (headless Chromium) to render JavaScript-heavy pages
and extract dynamically loaded content that the HTTP spider would miss:
  - Routes loaded by React Router / Vue Router / Angular
  - XHR / fetch calls made on page load
  - DOM elements added by JS
  - localStorage / sessionStorage API patterns
"""
import asyncio
import json
import logging
import re
from typing import Optional
from urllib.parse import urlparse

from core.config import AgentConfig
from core.target import Endpoint, Parameter, Target

logger = logging.getLogger(__name__)

# Intercept these request types
XHR_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE"}


class JSRenderer:
    def __init__(self, config: AgentConfig):
        self.config = config

    async def render_and_discover(self, target: Target) -> Target:
        """
        Visit each HTML page with headless Chromium and capture
        all network requests made during page execution.
        """
        try:
            from playwright.async_api import async_playwright
        except ImportError:
            logger.warning("[js] Playwright not installed — skipping JS rendering")
            return target

        async with async_playwright() as p:
            browser = await p.chromium.launch(
                headless=True,
                args=["--no-sandbox", "--disable-setuid-sandbox"],
            )
            context = await browser.new_context(
                user_agent=self.config.user_agent,
                extra_http_headers=target.auth_headers or {},
                ignore_https_errors=True,
            )

            # Collect all XHR / fetch calls
            discovered: list[Endpoint] = []

            async def on_request(request):
                if request.resource_type in ("xhr", "fetch"):
                    url = request.url
                    method = request.method
                    if method in XHR_METHODS:
                        params = []
                        # Try to parse POST body
                        body = None
                        try:
                            body = request.post_data
                        except Exception:
                            pass
                        if body:
                            try:
                                parsed_body = json.loads(body)
                                for k, v in parsed_body.items():
                                    params.append(Parameter(
                                        name=k,
                                        location="body",
                                        value_sample=str(v)[:64],
                                    ))
                            except Exception:
                                pass
                        ep = Endpoint(
                            url=url, method=method,
                            parameters=params,
                            content_type=request.headers.get("content-type"),
                            body_sample=body,
                        )
                        discovered.append(ep)

            page = await context.new_page()
            page.on("request", on_request)

            # Visit up to 10 most interesting HTML pages
            html_endpoints = [
                e for e in target.endpoints
                if e.method == "GET" and not e.url.endswith((
                    ".js", ".css", ".png", ".jpg", ".ico", ".svg", ".woff"
                ))
            ][:10]

            for endpoint in html_endpoints:
                try:
                    logger.debug(f"[js] Rendering {endpoint.url}")
                    await page.goto(
                        endpoint.url,
                        wait_until="networkidle",
                        timeout=self.config.request_timeout * 1000,
                    )
                    # Trigger common interactions
                    await page.evaluate("""
                        document.querySelectorAll('button, [role=button]').forEach(b => {
                            try { b.click(); } catch(e) {}
                        });
                    """)
                    await asyncio.sleep(1)
                except Exception as e:
                    logger.debug(f"[js] Render error for {endpoint.url}: {e}")

            await browser.close()

            for ep in discovered:
                target.add_endpoint(ep)
                logger.debug(f"[js] XHR discovered: {ep.method} {ep.url}")

            logger.info(f"[js] JS rendering added {len(discovered)} endpoints")
        return target
