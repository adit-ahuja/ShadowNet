"""
HTTP Spider

Discovers all reachable endpoints by:
  1. Crawling HTML links recursively
  2. Parsing forms and extracting parameters
  3. Probing common API path patterns
  4. Detecting and parsing OpenAPI / Swagger specs
  5. Detecting GraphQL endpoints
  6. Analyzing JavaScript files for embedded API routes
"""
import asyncio
import json
import logging
import re
from typing import Optional
from urllib.parse import urljoin, urlparse, parse_qs

import httpx
from bs4 import BeautifulSoup

from core.config import AgentConfig
from core.target import Endpoint, Parameter, Target

logger = logging.getLogger(__name__)

# Common API spec paths to probe
OPENAPI_PATHS = [
    "/openapi.json", "/swagger.json", "/api-docs", "/api/docs",
    "/api/v1/openapi.json", "/api/v2/openapi.json",
    "/swagger/v1/swagger.json", "/.well-known/openapi.json",
]
GRAPHQL_PATHS = ["/graphql", "/api/graphql", "/gql", "/query"]
ADMIN_PATHS = ["/admin", "/admin/", "/dashboard", "/api/admin"]

# JS route extraction patterns
JS_ROUTE_PATTERNS = [
    re.compile(r'''(?:path|url|route|endpoint)\s*[:=]\s*['"`]([/][^'"`\s]+)['"`]'''),
    re.compile(r'''fetch\s*\(\s*['"`]([/][^'"`\s]+)['"`]'''),
    re.compile(r'''axios\.[a-z]+\s*\(\s*['"`]([/][^'"`\s]+)['"`]'''),
    re.compile(r'''"(\/api\/[^"]+)"'''),
]


class Spider:
    def __init__(self, config: AgentConfig):
        self.config = config
        self._visited: set[tuple[str, str]] = set()  # (url, method)
        self._queue: asyncio.Queue = asyncio.Queue()
        self._client: Optional[httpx.AsyncClient] = None

    def _in_scope(self, url: str) -> bool:
        base = urlparse(self.config.target_url)
        target = urlparse(url)
        if target.netloc == base.netloc:
            return True
        if self.config.follow_subdomains and target.netloc.endswith(base.netloc):
            return True
        return False

    def _normalize_url(self, url: str, base: str) -> Optional[str]:
        if url.startswith(("http://", "https://")):
            normalized = url
        elif url.startswith("/"):
            parsed = urlparse(base)
            normalized = f"{parsed.scheme}://{parsed.netloc}{url}"
        elif url.startswith("//"):
            parsed = urlparse(base)
            normalized = f"{parsed.scheme}:{url}"
        else:
            normalized = urljoin(base, url)
        # Strip fragments
        normalized = normalized.split("#")[0]
        return normalized if self._in_scope(normalized) else None

    def _parse_form(self, form, page_url: str) -> Optional[Endpoint]:
        action = form.get("action", "") or page_url
        method = (form.get("method", "GET") or "GET").upper()
        url = self._normalize_url(action, page_url) or page_url

        params = []
        for inp in form.find_all(["input", "textarea", "select"]):
            name = inp.get("name")
            if not name:
                continue
            value = inp.get("value", "test")
            input_type = inp.get("type", "text")
            params.append(Parameter(
                name=name,
                location="body" if method == "POST" else "query",
                value_sample=str(value),
                inferred_type="string",
            ))

        return Endpoint(
            url=url,
            method=method,
            parameters=params,
            content_type="application/x-www-form-urlencoded" if method == "POST" else None,
        )

    def _extract_query_params(self, url: str) -> list[Parameter]:
        parsed = urlparse(url)
        params = []
        for k, values in parse_qs(parsed.query).items():
            params.append(Parameter(
                name=k,
                location="query",
                value_sample=values[0] if values else "",
                inferred_type=self._infer_type(values[0] if values else ""),
            ))
        return params

    def _infer_type(self, value: str) -> str:
        import re
        if re.match(r"^\d+$", value):
            return "integer"
        if re.match(r"^[0-9a-f-]{36}$", value, re.I):
            return "uuid"
        if "@" in value:
            return "email"
        if value.lower() in ("true", "false"):
            return "boolean"
        return "string"

    async def _fetch(self, url: str, method: str = "GET", **kwargs) -> Optional[httpx.Response]:
        try:
            resp = await self._client.request(
                method, url,
                timeout=self.config.request_timeout,
                follow_redirects=True,
                **kwargs,
            )
            return resp
        except Exception as e:
            logger.debug(f"[spider] Fetch failed {method} {url}: {e}")
            return None

    async def _process_page(self, url: str, target: Target):
        resp = await self._fetch(url)
        if not resp:
            return

        # Record this endpoint
        query_params = self._extract_query_params(url)
        endpoint = Endpoint(
            url=url,
            method="GET",
            parameters=query_params,
            response_code=resp.status_code,
            response_length=len(resp.content),
        )
        target.add_endpoint(endpoint)

        content_type = resp.headers.get("content-type", "")
        if "html" not in content_type:
            return

        soup = BeautifulSoup(resp.text, "html.parser")

        # Extract links
        for tag in soup.find_all(["a", "link"], href=True):
            href = tag.get("href", "")
            normalized = self._normalize_url(href, url)
            if normalized and (normalized, "GET") not in self._visited:
                await self._queue.put((normalized, "GET"))

        # Extract forms
        for form in soup.find_all("form"):
            ep = self._parse_form(form, url)
            if ep:
                target.add_endpoint(ep)
                logger.debug(f"[spider] Form found: {ep.method} {ep.url}")

        # Extract script src for JS analysis
        for script in soup.find_all("script", src=True):
            src = self._normalize_url(script["src"], url)
            if src:
                await self._analyze_js(src, target)

    async def _analyze_js(self, js_url: str, target: Target):
        """Extract API routes from JavaScript bundles."""
        resp = await self._fetch(js_url)
        if not resp or "javascript" not in resp.headers.get("content-type", ""):
            return
        found = set()
        for pattern in JS_ROUTE_PATTERNS:
            for match in pattern.findall(resp.text):
                if len(match) < 100:  # sanity check
                    found.add(match)
        for path in found:
            full_url = f"{urlparse(self.config.target_url).scheme}://{urlparse(self.config.target_url).netloc}{path}"
            ep = Endpoint(url=full_url, method="GET")
            target.add_endpoint(ep)
            logger.debug(f"[spider] JS route found: {path}")

    async def _probe_openapi(self, target: Target):
        """Try common OpenAPI spec paths and parse if found."""
        base = self.config.target_url.rstrip("/")
        for path in OPENAPI_PATHS:
            resp = await self._fetch(f"{base}{path}")
            if not resp or resp.status_code != 200:
                continue
            try:
                spec = resp.json()
                target.openapi_spec = spec
                logger.info(f"[spider] OpenAPI spec found at {path}")
                self._parse_openapi(spec, base, target)
                return
            except Exception:
                continue

    def _parse_openapi(self, spec: dict, base_url: str, target: Target):
        servers = spec.get("servers", [{"url": base_url}])
        server_url = servers[0].get("url", base_url) if servers else base_url
        if not server_url.startswith("http"):
            server_url = base_url + server_url

        for path, path_item in spec.get("paths", {}).items():
            for method, operation in path_item.items():
                if method.upper() not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
                    continue
                url = server_url.rstrip("/") + path
                params = []
                for p in operation.get("parameters", []):
                    params.append(Parameter(
                        name=p.get("name", ""),
                        location=p.get("in", "query"),
                        value_sample="test",
                        inferred_type=p.get("schema", {}).get("type", "string"),
                    ))
                ep = Endpoint(
                    url=url,
                    method=method.upper(),
                    parameters=params,
                )
                target.add_endpoint(ep)
        logger.info(f"[spider] Parsed {len(target.endpoints)} endpoints from OpenAPI spec")

    async def _probe_graphql(self, target: Target):
        base = self.config.target_url.rstrip("/")
        for path in GRAPHQL_PATHS:
            url = f"{base}{path}"
            # Introspection query
            introspection = {
                "query": "{ __schema { types { name fields { name } } } }"
            }
            resp = await self._fetch(url, method="POST", json=introspection)
            if resp and resp.status_code == 200:
                try:
                    data = resp.json()
                    if "data" in data:
                        target.graphql_schema = json.dumps(data)
                        ep = Endpoint(url=url, method="POST",
                                      content_type="application/json")
                        target.add_endpoint(ep)
                        logger.info(f"[spider] GraphQL endpoint found at {path}")
                        return
                except Exception:
                    pass

    async def _probe_common_paths(self, target: Target):
        """Probe common API and admin paths that crawling might miss."""
        base = self.config.target_url.rstrip("/")
        common = [
            "/api/users", "/api/v1/users", "/api/v2/users",
            "/api/products", "/api/orders", "/api/settings",
            "/api/health", "/api/status", "/api/me", "/api/profile",
            "/api/auth/login", "/api/auth/register", "/api/auth/logout",
            "/.env", "/.git/config", "/config.json", "/robots.txt",
            "/sitemap.xml", "/api-docs.json",
        ] + ADMIN_PATHS
        for path in common:
            url = f"{base}{path}"
            if (url, "GET") in self._visited:
                continue
            resp = await self._fetch(url)
            if resp and resp.status_code not in (404, 410):
                ep = Endpoint(
                    url=url, method="GET",
                    response_code=resp.status_code,
                    response_length=len(resp.content),
                )
                target.add_endpoint(ep)

    async def crawl(self) -> Target:
        base_url = self.config.target_url
        target = Target(base_url=base_url)

        headers = {"User-Agent": self.config.user_agent}
        if self.config.auth_token:
            headers["Authorization"] = f"Bearer {self.config.auth_token}"
            target.auth_headers = headers

        limits = httpx.Limits(max_connections=self.config.crawler_workers)
        async with httpx.AsyncClient(
            headers=headers,
            follow_redirects=True,
            limits=limits,
        ) as client:
            self._client = client

            # Seed queue
            await self._queue.put((base_url, "GET"))

            # Parallel crawl workers
            async def worker():
                while True:
                    try:
                        url, method = await asyncio.wait_for(
                            self._queue.get(), timeout=3
                        )
                    except asyncio.TimeoutError:
                        break

                    if (url, method) in self._visited:
                        self._queue.task_done()
                        continue
                    if len(self._visited) >= self.config.max_pages:
                        self._queue.task_done()
                        continue

                    self._visited.add((url, method))
                    logger.debug(f"[spider] Crawling {method} {url}")
                    await self._process_page(url, target)
                    await asyncio.sleep(self.config.crawl_delay_ms / 1000)
                    self._queue.task_done()

            workers = [
                asyncio.create_task(worker())
                for _ in range(self.config.crawler_workers)
            ]
            await asyncio.gather(*workers, return_exceptions=True)

            # Probes (run after crawl)
            await self._probe_openapi(target)
            await self._probe_graphql(target)
            await self._probe_common_paths(target)

        logger.info(f"[spider] Crawl complete: {len(target.endpoints)} endpoints")
        return target
