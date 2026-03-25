from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
import logging

from core.config import get_settings
from core.database import init_db
from api.routes import scans, findings, reports, webhooks, targets, gate
from api.auth import require_auth

settings = get_settings()
logging.basicConfig(level=logging.DEBUG if settings.DEBUG else logging.INFO)
logger = logging.getLogger(__name__)


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("ShadowNet Platform starting up...")
    await init_db()
    yield
    logger.info("ShadowNet Platform shutting down.")


app = FastAPI(
    title="ShadowNet Platform API",
    version="1.0.0",
    description="Autonomous red team agent platform — platform & orchestration layer",
    lifespan=lifespan,
    docs_url="/docs" if settings.DEBUG else None,
    redoc_url="/redoc" if settings.DEBUG else None,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# All /api/v1/* routes require a bearer token matching SECRET_KEY.
# /health is public (used by Docker and load-balancer healthchecks).
_auth = [Depends(require_auth)]

app.include_router(targets.router,  prefix="/api/v1/targets",  tags=["Targets"],    dependencies=_auth)
app.include_router(scans.router,    prefix="/api/v1/scans",    tags=["Scans"],      dependencies=_auth)
app.include_router(findings.router, prefix="/api/v1/findings", tags=["Findings"],   dependencies=_auth)
app.include_router(reports.router,  prefix="/api/v1/reports",  tags=["Reports"],    dependencies=_auth)
app.include_router(webhooks.router, prefix="/api/v1/webhooks", tags=["Webhooks"],   dependencies=_auth)
app.include_router(gate.router,     prefix="/api/v1/gate",     tags=["CI/CD Gate"], dependencies=_auth)


@app.get("/health")
async def health():
    return {"status": "ok", "service": "shadownet-platform"}
