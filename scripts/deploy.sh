#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  ShadowNet — deploy.sh
#  Full deployment: builds both images, migrates DB, starts services.
#  Usage:
#    ./scripts/deploy.sh              # production deploy
#    ./scripts/deploy.sh --dev        # dev mode with live-reload
#    ./scripts/deploy.sh --ci         # CI mode (no interactive prompts)
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MODE="${1:-}"
CI_MODE=false
DEV_MODE=false

[[ "$MODE" == "--ci" ]] && CI_MODE=true
[[ "$MODE" == "--dev" ]] && DEV_MODE=true

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; CYAN='\033[0;36m'; NC='\033[0m'
info()    { echo -e "${CYAN}[shadownet]${NC} $*"; }
success() { echo -e "${GREEN}[shadownet]${NC} $*"; }
warn()    { echo -e "${YELLOW}[shadownet]${NC} $*"; }
error()   { echo -e "${RED}[shadownet]${NC} $*" >&2; exit 1; }

cd "$ROOT"

# ─── 1. Pre-flight checks ─────────────────────────────────────────────────────
info "Running pre-flight checks..."
command -v docker  >/dev/null 2>&1 || error "docker not found — install Docker Desktop or Engine"
command -v docker-compose >/dev/null 2>&1 || \
  (docker compose version >/dev/null 2>&1) || error "docker compose not found"

# Use 'docker compose' (V2) or fall back to 'docker-compose' (V1)
COMPOSE="docker compose"
docker compose version >/dev/null 2>&1 || COMPOSE="docker-compose"

[[ -f ".env" ]] || {
  warn ".env not found — copying from .env.example"
  cp .env.example .env
  if [[ "$CI_MODE" == false ]]; then
    warn "Edit .env with your secrets before continuing."
    read -rp "Press ENTER when done, or Ctrl+C to abort: "
  fi
}

# Validate critical env vars
source .env 2>/dev/null || true
[[ -z "${ANTHROPIC_API_KEY:-}" ]] && warn "ANTHROPIC_API_KEY is not set — LLM reasoning will fail"
[[ -z "${GITHUB_TOKEN:-}" ]]      && warn "GITHUB_TOKEN is not set — fix PRs will be disabled"

success "Pre-flight checks passed"

# ─── 2. Build agent image ─────────────────────────────────────────────────────
info "Building agent image (shadownet-agent:latest)..."
docker build \
  --tag shadownet-agent:latest \
  --label "shadownet.built=$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  --label "shadownet.contract.version=1.0" \
  ./agent/
success "Agent image built"

# ─── 3. Build platform images ─────────────────────────────────────────────────
info "Building platform images..."
$COMPOSE build --parallel api worker
success "Platform images built"

# ─── 4. Start infrastructure ──────────────────────────────────────────────────
info "Starting postgres and redis..."
$COMPOSE up -d postgres redis

info "Waiting for postgres to be ready..."
RETRIES=30
until $COMPOSE exec -T postgres pg_isready -U shadownet >/dev/null 2>&1 || [[ $RETRIES -eq 0 ]]; do
  sleep 2
  RETRIES=$((RETRIES - 1))
done
[[ $RETRIES -eq 0 ]] && error "Postgres failed to start after 60s"

info "Waiting for redis to be ready..."
RETRIES=15
until $COMPOSE exec -T redis redis-cli ping >/dev/null 2>&1 || [[ $RETRIES -eq 0 ]]; do
  sleep 1
  RETRIES=$((RETRIES - 1))
done
[[ $RETRIES -eq 0 ]] && error "Redis failed to start after 15s"
success "Infrastructure ready"

# ─── 5. Run database migrations ───────────────────────────────────────────────
info "Running database migrations..."
$COMPOSE run --rm api python -c "
import asyncio
from core.database import init_db
asyncio.run(init_db())
print('Migrations complete')
"
success "Database migrations applied"

# ─── 6. Start platform services ───────────────────────────────────────────────
info "Starting platform services (api, worker, beat)..."
if [[ "$DEV_MODE" == true ]]; then
  $COMPOSE --profile dev up -d
else
  $COMPOSE up -d api worker beat
fi

info "Waiting for API to be healthy..."
RETRIES=30
until curl -sf http://localhost:8000/health >/dev/null 2>&1 || [[ $RETRIES -eq 0 ]]; do
  sleep 2
  RETRIES=$((RETRIES - 1))
done
[[ $RETRIES -eq 0 ]] && error "API failed health check after 60s"

success "All services started"
echo ""
echo -e "  ${GREEN}ShadowNet is running${NC}"
echo -e "  API:    ${CYAN}http://localhost:8000${NC}"
echo -e "  Docs:   ${CYAN}http://localhost:8000/docs${NC}  (debug mode only)"
echo -e "  Health: ${CYAN}http://localhost:8000/health${NC}"
echo ""
info "Next: register a target with ./scripts/register-target.sh <url>"
