"""
Target Mirror Proxy

Runs inside the isolated sandbox network.
Proxies all HTTP requests to the real target URL so the agent
attacks a controlled mirror, never production directly.

The sandbox manager starts this container before the agent container,
then points the agent at http://shadownet-target-{scan_id}:8080
"""
import os
import logging
import httpx
from fastapi import FastAPI, Request, Response
import uvicorn

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger("target-mirror")

TARGET_URL = os.environ.get("TARGET_URL", "").rstrip("/")
PORT = int(os.environ.get("PORT", 8080))

if not TARGET_URL:
    raise RuntimeError("TARGET_URL environment variable is required")

app = FastAPI()
_client = httpx.AsyncClient(
    base_url=TARGET_URL,
    follow_redirects=False,
    timeout=30,
    verify=False,  # allow self-signed certs on staging targets
)


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"])
async def proxy(request: Request, path: str):
    url = f"/{path}"
    if request.url.query:
        url = f"{url}?{request.url.query}"

    # Forward all headers except host
    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in ("host", "content-length")
    }

    body = await request.body()

    logger.info(f"[mirror] {request.method} {url}")

    try:
        resp = await _client.request(
            method=request.method,
            url=url,
            headers=headers,
            content=body,
        )
        return Response(
            content=resp.content,
            status_code=resp.status_code,
            headers=dict(resp.headers),
            media_type=resp.headers.get("content-type"),
        )
    except Exception as e:
        logger.error(f"[mirror] Proxy error: {e}")
        return Response(content=f"Mirror proxy error: {e}", status_code=502)


@app.get("/__shadownet__/health")
async def health():
    return {"status": "ok", "target": TARGET_URL}


if __name__ == "__main__":
    logger.info(f"[mirror] Starting proxy → {TARGET_URL}")
    uvicorn.run(app, host="0.0.0.0", port=PORT, log_level="warning")
