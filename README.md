# ShadowNet — Autonomous Red Team Agent

> Hacks your own product before real hackers do.

ShadowNet is a fully autonomous penetration testing platform. Point it at a deployed staging URL and it crawls your app like a hacker, generates AI-driven attack hypotheses per endpoint, executes 9 vulnerability modules in parallel, verifies every finding to filter false positives, scores each finding with CVSS v3.1, generates a PDF pen-test report, opens fix PRs on GitHub automatically, and blocks your CI/CD pipeline when high-severity issues are found — then re-scans automatically after the fix PR merges.

![Python](https://img.shields.io/badge/Python-3.11+-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.111-009688?logo=fastapi&logoColor=white)
![Celery](https://img.shields.io/badge/Celery-5.4-37814A?logo=celery&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-15-4169E1?logo=postgresql&logoColor=white)

---

## Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│  CI/CD Pipeline  ─────────────────────────────── GitHub Actions     │
│  (shadownet.yml gate blocks deploys on high+ findings)              │
└───────────────────────────┬─────────────────────────────────────────┘
                            │ POST /api/v1/scans/
┌───────────────────────────▼─────────────────────────────────────────┐
│  Platform API  (FastAPI · port 8000)                                │
│  /targets  /scans  /findings  /reports  /gate  /webhooks            │
└───────────┬─────────────────────────────────────────────────────────┘
            │ Celery task
┌───────────▼─────────────────────────────────────────────────────────┐
│  Celery Worker                                                       │
│  run_scan → sandbox → ingest → dedup → CVSS → report → PR → notify │
└───────────┬─────────────────────────────────────────────────────────┘
            │ docker run --network=isolated --internal=true
┌───────────▼─────────────────────────────────────────────────────────┐
│  Docker Sandbox  (bridge network, internal=true, no internet)        │
│  ┌────────────────────┐  ┌──────────────────────────────────────┐  │
│  │  Target Mirror     │  │  Agent Container                     │  │
│  │  (clone of app)    │◄─┤  Spider + JSRenderer (Playwright)    │  │
│  └────────────────────┘  │  HypothesisGenerator (Claude)        │  │
│                           │  9 exploit modules (thread pool)     │  │
│                           │  FP filter + confidence scorer       │  │
│                           │  NDJSON → stdout                     │  │
│                           └──────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
            │ NDJSON findings stream
┌───────────▼─────────────────────────────────────────────────────────┐
│  PostgreSQL  (8 tables)                                              │
│  targets · scans · findings · reports · webhooks · schedules        │
└───────────┬─────────────────────────────────────────────────────────┘
            │
   ┌────────┴──────────┬──────────────────┐
   ▼                   ▼                  ▼
PDF Report        GitHub Fix PR      Slack / PagerDuty / Jira
(WeasyPrint)      (PyGithub)         (HMAC-signed webhooks)
```

---

## Repository Structure

```
shadownet/
├── agent/                         # AI red team brain (Dev 1)
│   ├── agent.py                   # Entrypoint — 4-phase pipeline orchestrator
│   ├── core/
│   │   ├── config.py              # AgentConfig — reads all SHADOWNET_* env vars
│   │   ├── models.py              # Finding dataclass (shared contract with platform)
│   │   └── target.py              # Target, Endpoint, Parameter dataclasses
│   ├── crawler/
│   │   ├── spider.py              # HTTP crawler + OpenAPI/GraphQL/JS link discovery
│   │   ├── js_renderer.py         # Playwright headless XHR route discovery
│   │   └── auth.py                # Form login, JWT, CSRF token handling
│   ├── reasoning/
│   │   ├── llm.py                 # Anthropic API client (Claude)
│   │   ├── hypotheses.py          # Per-endpoint LLM attack hypothesis generation
│   │   └── planner.py             # Attack chaining + re-planning every 10 modules
│   ├── modules/
│   │   ├── base.py                # BaseModule, shared httpx client
│   │   ├── sqli.py                # Error-based, boolean-blind, time-based SQLi
│   │   ├── xss.py                 # Reflected + stored XSS, context-aware payloads
│   │   ├── broken_auth.py         # JWT alg:none, unprotected endpoints, weak creds
│   │   ├── api_leak.py            # Secrets, stack traces, .env files, internal IPs
│   │   └── extras.py              # SSRF, IDOR, path traversal, SSTI, open redirect
│   ├── regression/
│   │   └── confidence.py          # False-positive filter + confidence scorer
│   ├── output/
│   │   └── formatter.py           # NDJSON stdout emitter + patch file writer
│   ├── tests/test_agent.py        # 50+ unit tests (respx-mocked HTTP, no live calls)
│   ├── Dockerfile
│   └── requirements.txt
│
├── platform/                      # Orchestration & reporting (Dev 2)
│   ├── api/
│   │   ├── main.py                # FastAPI app, lifespan, CORS, JWT auth middleware
│   │   └── routes/
│   │       ├── targets.py         # Target CRUD
│   │       ├── scans.py           # Trigger, poll, cancel scans
│   │       ├── findings.py        # List, filter, update status, trigger PR/rescan
│   │       ├── reports.py         # Download PDF or markdown
│   │       ├── gate.py            # CI/CD pass/fail endpoint with override support
│   │       └── webhooks.py        # Webhook subscription CRUD
│   ├── core/
│   │   ├── config.py              # Pydantic settings (all env vars)
│   │   ├── database.py            # Async SQLAlchemy engine + session factory
│   │   └── models.py              # 6 ORM models + 4 enums
│   ├── worker/
│   │   └── tasks.py               # 4 Celery tasks + Beat schedule
│   ├── sandbox/
│   │   └── manager.py             # Docker sandbox lifecycle manager
│   ├── findings/
│   │   ├── dedup.py               # SHA-256 fingerprinting + normalised endpoint dedup
│   │   └── repository.py          # All findings DB operations
│   ├── reports/
│   │   ├── cvss.py                # Full CVSS v3.1 implementation (parse + compute)
│   │   ├── generator.py           # Markdown + PDF report generator (Jinja2 + WeasyPrint)
│   │   └── templates/report.md.j2 # Report template
│   ├── github/
│   │   └── pr_generator.py        # Fix branch + PR creation via PyGithub
│   ├── notifications/
│   │   └── webhooks.py            # Slack, PagerDuty, Jira, generic HMAC-signed POST
│   ├── migrations/                # Alembic schema migrations
│   ├── tests/test_platform.py     # Platform unit tests
│   └── docker/
│       ├── platform.Dockerfile
│       ├── worker.Dockerfile
│       └── sandbox/Dockerfile     # Sandbox image for agent execution
│
├── tests/
│   └── test_integration.py        # Cross-system integration tests (8 sections)
│
├── scripts/
│   ├── deploy.sh                  # Build → migrate → start all services
│   ├── test.sh                    # Full test suite (static + unit + integration)
│   ├── register-target.sh         # Register a target + trigger first scan
│   └── monitor.sh                 # Live-poll scan status and stream findings
│
├── docker/
│   └── nginx-stub/                # Local dev target mirror (nginx stub)
│
├── .github/
│   └── workflows/shadownet.yml    # GitHub Actions CI/CD gate workflow
│
├── CONTRACT.md                    # Agent ↔ Platform NDJSON interface spec
├── docker-compose.yml
└── .env.example
```

---

## Quick Start (Docker)

**Prerequisites:** Docker Engine 24+, Docker Compose V2, Anthropic API key.

```bash
# 1. Clone and configure
git clone https://github.com/your-org/shadownet.git
cd shadownet
cp .env.example .env
# Edit .env: set ANTHROPIC_API_KEY, SECRET_KEY, and optionally GITHUB_TOKEN

# 2. Build the agent image (platform pulls it at scan time)
docker build -t shadownet-agent:latest ./agent

# 3. Deploy all services
./scripts/deploy.sh
# Builds platform + worker, runs migrations, starts api/worker/beat

# 4. Verify
curl http://localhost:8000/health    # {"status":"ok"}

# 5. Register a target and kick off the first scan
./scripts/register-target.sh https://staging.myapp.com \
  --name "My App Staging" \
  --repo my-org/my-repo \
  --fail-on high \
  --scan

# 6. Monitor
./scripts/monitor.sh <scan-id> --watch
```

For local development with a stub target (nginx mirror on port 8888):

```bash
docker compose --profile dev up
```

---

## Local Development

```bash
# Python venvs
python3 -m venv venv && source venv/bin/activate

# Agent
pip install -r agent/requirements.txt
playwright install chromium   # for JS rendering

# Platform
pip install -r platform/requirements.txt

# Infra only
docker compose up -d postgres redis

# Environment
cp .env.example .env
export $(grep -v '^#' .env | xargs)

# Migrations
cd platform && alembic upgrade head

# API (hot-reload)
uvicorn api.main:app --reload --port 8000

# Worker (separate terminal)
celery -A worker.tasks worker --loglevel=info --concurrency=4

# Beat scheduler (separate terminal)
celery -A worker.tasks beat --loglevel=info
```

Swagger UI: [http://localhost:8000/docs](http://localhost:8000/docs)

---

## Environment Variables

A single `.env` file is shared by all services.

| Variable | Required | Default | Description |
|---|---|---|---|
| `ANTHROPIC_API_KEY` | ✅ | — | Claude API key — powers hypothesis generation and attack planning |
| `DATABASE_URL` | ✅ | — | PostgreSQL asyncpg URL |
| `REDIS_URL` | ✅ | `redis://redis:6379/0` | Redis URL |
| `CELERY_BROKER_URL` | ✅ | `redis://redis:6379/0` | Celery broker |
| `CELERY_RESULT_BACKEND` | ✅ | `redis://redis:6379/1` | Celery result backend |
| `SECRET_KEY` | ✅ | `change-me` | JWT signing secret — generate with `openssl rand -hex 32` |
| `AGENT_IMAGE` | ✅ | `shadownet-agent:latest` | Docker image tag for agent container |
| `SHADOWNET_CONTRACT_VERSION` | ✅ | `1.0` | Must match on both agent and platform — fails loudly on mismatch |
| `GITHUB_TOKEN` | — | — | GitHub PAT for fix PR creation (needs `repo` scope) |
| `SLACK_WEBHOOK_URL` | — | — | Slack incoming webhook URL |
| `PAGERDUTY_ROUTING_KEY` | — | — | PagerDuty events API routing key (critical findings only) |
| `DEFAULT_FAIL_SEVERITY` | — | `high` | Gate threshold: `critical` / `high` / `medium` / `low` |
| `ALLOW_OVERRIDE` | — | `true` | Allow emergency gate bypass via `?override=true` |
| `SANDBOX_CPU_LIMIT` | — | `0.5` | CPU cores per agent container |
| `SANDBOX_MEMORY_LIMIT` | — | `512m` | Memory per agent container |
| `SANDBOX_TIMEOUT_SECONDS` | — | `3600` | Max scan duration (1 hour) |
| `AUTO_RESCAN_ON_FIX` | — | `true` | Trigger targeted re-scan after fix PR merges |
| `RESCAN_DELAY_SECONDS` | — | `300` | Delay before re-scan after merge (allows deploy to propagate) |
| `SCHEDULER_ENABLED` | — | `true` | Enable Celery Beat scheduled scans |
| `NIGHTLY_SCAN_CRON` | — | `0 2 * * *` | Default cron expression for scheduled scans |
| `REPORTS_DIR` | — | `/tmp/shadownet/reports` | Report output directory (mount as a volume in production) |

---

## API Reference

All routes are prefixed `/api/v1`. Interactive docs at [http://localhost:8000/docs](http://localhost:8000/docs). Protected routes require `Authorization: Bearer <SECRET_KEY>`.

### Targets

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/v1/targets/` | Register a new scan target |
| `GET` | `/api/v1/targets/` | List all targets |
| `GET` | `/api/v1/targets/{id}` | Get target details |
| `PATCH` | `/api/v1/targets/{id}` | Update target config (repo, schedule, fail threshold) |
| `DELETE` | `/api/v1/targets/{id}` | Delete target and all its scans/findings |

### Scans

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/v1/scans/` | Trigger a new scan (202 — async Celery task) |
| `GET` | `/api/v1/scans/` | List scans (filter by `target_id`, `status`) |
| `GET` | `/api/v1/scans/{id}` | Get scan status + finding severity counts |
| `POST` | `/api/v1/scans/{id}/cancel` | Cancel a pending or running scan |

**Scan triggers:** `"api"` (manual), `"ci"` (GitHub Actions), `"schedule"` (Celery Beat), `"rescan"` (post-fix).

**Scan statuses:** `pending` → `running` → `completed` / `failed` / `cancelled`

### Findings

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/findings/` | List findings (filter by `scan_id`, `severity`, `status`, `vuln_type`) |
| `GET` | `/api/v1/findings/{id}` | Get one finding |
| `PATCH` | `/api/v1/findings/{id}/status` | Update finding status (`confirmed`, `false_positive`, `accepted_risk`) |
| `POST` | `/api/v1/findings/{id}/fix-pr` | Manually trigger a fix PR for a finding (202) |
| `POST` | `/api/v1/findings/{id}/rescan` | Manually trigger a targeted re-scan for a finding (202) |

**Finding statuses:** `new` → `confirmed` / `false_positive` / `accepted_risk` → `fixed` / `reopened`

### Reports

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/reports/{scan_id}/download` | Download PDF report |
| `GET` | `/api/v1/reports/{scan_id}/markdown` | Download markdown report |

### Gate (CI/CD)

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/api/v1/gate/{scan_id}` | Get gate pass/fail result |

Query params:
- `fail_on` — override severity threshold for this check (`critical`/`high`/`medium`/`low`)
- `override=true` — emergency bypass (only works if `ALLOW_OVERRIDE=true`)

**Response:**
```json
{
  "scan_id": "uuid",
  "status": "completed",
  "passed": false,
  "reason": "Found critical, high severity findings — deployment blocked",
  "fail_on_severity": "high",
  "findings_summary": { "critical": 1, "high": 2, "medium": 4 },
  "report_url": "/api/v1/reports/<scan_id>/download",
  "duration_seconds": 312
}
```

### Webhooks

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/api/v1/webhooks/` | Subscribe a URL to finding alerts for a target |
| `GET` | `/api/v1/webhooks/` | List subscriptions |
| `PATCH` | `/api/v1/webhooks/{id}` | Update subscription (min severity, enable/disable) |
| `DELETE` | `/api/v1/webhooks/{id}` | Remove subscription |

---

## How a Scan Works

### 1. Trigger (API → Celery)

`POST /api/v1/scans/` creates a `Scan` row in `pending` status and calls `run_scan.delay(scan_id)`. The API returns 202 immediately.

### 2. Sandbox provisioning

The Celery worker calls `SandboxManager.run()`, which:
1. Creates a private Docker bridge network (`internal=true` — no external routing).
2. Starts a **target mirror** container — a proxy or clone of the real app — so the agent never touches production.
3. Starts the **agent container** with all `SHADOWNET_*` env vars injected, CPU/memory limits applied, and a timeout enforcer.

### 3. Agent pipeline (inside the container)

The agent runs a 4-phase pipeline and streams findings to stdout as NDJSON:

**Phase 1 — Crawl**
- `Spider` does recursive HTTP link crawling, discovers API routes from OpenAPI/Swagger specs and GraphQL introspection, and parses JS file imports.
- `JSRenderer` (Playwright, optional) headlessly renders pages and intercepts XHR/fetch calls to surface dynamic routes.
- `AuthManager` handles form-based login, JWT injection, and CSRF token extraction.

**Phase 2 — Hypothesis generation**
- `HypothesisGenerator` sends each discovered endpoint (method, path, parameters, response sample) to Claude and asks it to generate ranked attack hypotheses — which module to use, which parameter to target, and what to look for.

**Phase 3 — Parallel exploitation + re-planning**
- Hypotheses run in a `ThreadPoolExecutor` (configurable workers).
- Every 10 completions, `AttackPlanner` re-plans: it sends current findings back to Claude and asks whether attack chains should be adjusted (e.g. "this IDOR finding suggests the auth checks on `/admin/*` are also weak — test those next").
- Each module result goes through `FalsePositiveFilter` (verifies the finding is reproducible) and `ConfidenceScorer` before being emitted.

**Phase 4 — Output**
- Verified findings are emitted as NDJSON lines to stdout.
- If `suggested_fix` can be turned into a diff, a patch file is written to `SHADOWNET_OUTPUT_DIR`.
- A `SUMMARY:` line is written last with total HTTP requests fired, modules run, and duration.

### 4. Ingest + dedup

The worker reads stdout line by line. Each JSON finding is passed to `FindingRepository.ingest()`, which runs deduplication:

- **Fingerprint** = SHA-256 of `(target_id, vuln_type, normalised_endpoint, parameter)`, truncated to 16 hex chars.
- **Endpoint normalisation** strips UUIDs (→ `{uuid}`) and integer path segments (→ `{id}`) so `/users/123` and `/users/456` hash to the same bucket.
- **Duplicate found** → increment `recurrence_count`, update `last_seen_at`, carry forward latest evidence and payload. If status was `fixed` → set to `reopened`.
- **New finding** → insert row, compute CVSS score.

### 5. CVSS scoring

The platform implements the full CVSS v3.1 formula. If the agent provides a vector string (e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L`), it is parsed and scored. If not, a default vector for the `vuln_type` is used. The numeric score maps to severity: Critical (≥ 9.0), High (≥ 7.0), Medium (≥ 4.0), Low (> 0), Info (0).

### 6. Report generation

`ReportGenerator` renders the Jinja2 markdown template (findings table + severity summary + executive summary), writes a `.md` file, then converts it to PDF with WeasyPrint.

### 7. Fix PRs

For every new Critical or High finding where the target has a `github_repo` configured, `create_fix_pr_task` is queued. It:
1. Creates a branch `shadownet/fix-{vuln_type}-{finding_id[:8]}`.
2. Applies the patch file from `SHADOWNET_OUTPUT_DIR` if one exists; otherwise uses `suggested_fix` as PR description text.
3. Ensures severity labels exist on the repo (`security/critical`, `security/high`, etc.) then opens a PR with full finding metadata.
4. Stores `fix_pr_url`, `fix_pr_number`, `fix_branch` on the `Finding` row.

### 8. Notifications

`dispatch_finding_notifications` fires for every new finding. Severity routing:

| Severity | Channels |
|---|---|
| Critical | PagerDuty incident + Slack + Jira + generic webhooks |
| High | Slack + Jira + generic webhooks |
| Medium | Slack + generic webhooks |
| Low / Info | Generic webhooks only (if subscribed) |

Generic webhooks are HMAC-SHA256 signed — the signature is in `X-ShadowNet-Signature`.

### 9. Re-scan loop

`check_pr_merges` runs every 10 minutes via Celery Beat. It checks all open fix PRs via the GitHub API. When one merges, it marks the finding `fixed` and, if `AUTO_RESCAN_ON_FIX=true`, queues `run_targeted_rescan` after `RESCAN_DELAY_SECONDS`. The targeted re-scan sets `SHADOWNET_SCOPE_ENDPOINT`, `SHADOWNET_SCOPE_MODULES`, and `SHADOWNET_SCOPE_PAYLOAD_HINT` — the agent runs only the relevant module against the specific endpoint.

---

## Attack Modules

| Module | Techniques |
|---|---|
| `sqli` | Error-based, boolean-blind, time-based (SLEEP) injection — tests all string/int parameters |
| `xss` | Reflected and stored XSS with context-aware payload selection (HTML body / attribute / JS context) |
| `broken_auth` | JWT `alg:none` downgrade, unprotected sensitive endpoints, weak/default credential spray |
| `api_leak` | Secret patterns in responses (API keys, tokens, private keys), stack traces, `.env` / `.git` exposure, internal IP addresses in headers |
| `ssrf` | Out-of-band SSRF via URL parameters, header injection (`X-Forwarded-For`, `Host`) |
| `idor` | Increments/decrements object IDs in path and query params, checks for cross-user data access |
| `path_traversal` | Directory traversal via `../` sequences and URL encoding in file path parameters |
| `ssti` | Server-side template injection probe payloads for Jinja2, Twig, Freemarker, Velocity |
| `open_redirect` | Open redirect via `redirect_uri`, `next`, `url` parameters with external domain payloads |

All modules inherit from `BaseModule` and share a single `httpx` session with the auth headers from `AuthManager`.

---

## Agent ↔ Platform Contract

The full spec lives in `CONTRACT.md`. The key rules:

- Agent writes one JSON finding per stdout line (NDJSON).
- Last line is `SUMMARY:{...}` (prefixed, not plain JSON).
- **All logs go to stderr** — the platform never reads stderr.
- Platform reads stdout line-by-line and skips any line that doesn't start with `{`.
- `SHADOWNET_SCOPE_*` env vars enable targeted re-scans (single endpoint + module).
- Exit codes: `0` = success, `1` = fatal (scan incomplete), `2` = partial.

**Finding JSON (required fields only):**

```json
{
  "vuln_type": "sqli",
  "title": "SQL Injection in user search endpoint",
  "endpoint": "/api/v1/users/search",
  "http_method": "GET",
  "parameter": "q",
  "payload": "' OR 1=1--",
  "evidence": "HTTP 200 — response contains 4821 rows instead of 0",
  "description": "The q parameter is interpolated directly into a raw SQL query.",
  "suggested_fix": "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE name = %s', (q,))",
  "confidence": 0.97,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L"
}
```

`vuln_type` must be one of: `sqli`, `xss`, `broken_auth`, `api_leak`, `idor`, `ssrf`, `xxe`, `ssti`, `path_traversal`, `open_redirect`, `csrf`, `other`.

**Fix patch files (optional):** Write to `/output/fix-{fingerprint}.patch`. The PR generator applies the diff if present; otherwise uses `suggested_fix` as PR body text.

The integration test suite (`tests/test_integration.py`) validates the full contract — NDJSON parsing, `SUMMARY:` handling, fingerprint dedup, gate pass/fail — on every commit.

---

## Database Schema

Eight tables created by Alembic migrations.

| Table | Key Columns |
|---|---|
| `targets` | `id`, `url`, `name`, `github_repo`, `github_branch`, `schedule_enabled`, `schedule_cron`, `fail_on_severity` |
| `scans` | `id`, `target_id`, `status`, `triggered_by`, `scope_endpoint`, `scope_modules`, `scope_payload_hint`, `container_id`, `duration_seconds`, `http_requests_fired`, `modules_run`, `cpu_seconds`, `memory_peak_mb`, `git_commit_sha`, `git_branch`, `ci_run_id`, `error_message` |
| `findings` | `id`, `scan_id`, `vuln_type`, `title`, `endpoint`, `http_method`, `parameter`, `payload`, `evidence`, `description`, `suggested_fix`, `confidence`, `cvss_vector`, `cvss_score`, `severity`, `status`, `fingerprint`, `recurrence_count`, `fix_pr_url`, `fix_pr_number`, `fix_branch`, `last_rescan_id` |
| `reports` | `id`, `scan_id`, `markdown_path`, `pdf_path`, `summary` (JSON), `generated_at` |
| `webhook_subscriptions` | `id`, `target_id`, `url`, `provider` (slack/pagerduty/jira/generic), `min_severity`, `secret`, `enabled` |
| `scan_schedules` | `id`, `target_id`, `cron_expr`, `enabled`, `last_run_at`, `last_scan_id` |

Indexes are set on `findings.fingerprint`, `findings.status`, `findings.severity`, `scans.status`, and `scans.(target_id, created_at)`.

---

## CI/CD Gate

Copy `.github/workflows/shadownet.yml` to your app's repo and add three secrets:

| Secret | Value |
|--------|-------|
| `SHADOWNET_API_URL` | Public URL of your ShadowNet instance |
| `SHADOWNET_API_TOKEN` | Value of `SECRET_KEY` from your `.env` |
| `SHADOWNET_TARGET_ID` | UUID from `POST /api/v1/targets/` |

**What happens on every push to `main` / `staging` / `develop`:**

1. **Trigger** — calls `POST /api/v1/scans/` with `git_commit_sha`, `git_branch`, `ci_run_id`.
2. **Poll** — checks `GET /api/v1/scans/{id}` every 30 seconds, up to 90 minutes.
3. **Gate** — calls `GET /api/v1/gate/{scan_id}?fail_on=high`, evaluates `passed`.
4. **PR comment** — posts a findings summary table with a report download link.
5. **Artifacts** — uploads `shadownet-report.pdf` and `shadownet-report.md` with 90-day retention.
6. **Fail build** — exits 1 if `passed=false`.

**Manual workflow dispatch** (via Actions UI or `gh workflow run`) accepts two inputs:
- `fail_on` — override severity threshold for this run.
- `override` — emergency bypass flag (passes the gate unconditionally if `ALLOW_OVERRIDE=true`).

---

## Celery Tasks

| Task | Schedule | Description |
|---|---|---|
| `tasks.run_scan` | On-demand | Full scan pipeline: sandbox → ingest → dedup → CVSS → report → PRs → notify |
| `tasks.run_targeted_rescan` | On-demand | Scoped re-scan after a fix PR merges (single endpoint + module) |
| `tasks.create_fix_pr` | On-demand | Create GitHub fix branch + PR for a finding (max 2 retries) |
| `tasks.check_pr_merges` | Every 10 min | Poll all open fix PRs; trigger re-scan on merge |
| `tasks.run_scheduled_scans` | Every 1 min | Check `scan_schedules` table; fire due cron jobs |

Worker concurrency: 4 (configurable via `celery ... --concurrency`). `task_acks_late=True` ensures tasks are re-queued if the worker dies mid-scan.

---

## Running Tests

```bash
# All tests + static checks
./scripts/test.sh

# Individual suites
./scripts/test.sh --static       # syntax + contract enum parity validation
./scripts/test.sh --agent        # agent unit tests (respx-mocked HTTP)
./scripts/test.sh --platform     # platform unit tests (CVSS, dedup, gate)
./scripts/test.sh --integration  # cross-system pipeline tests

# Install test dependencies
pip install pytest pytest-asyncio pytest-cov respx httpx factory-boy
```

| Suite | Tests | What's covered |
|---|---|---|
| Static | 47 | Syntax check, CONTRACT enum parity (agent vs platform VulnType), field presence |
| Agent units | 50+ | All 9 modules, FP filter, confidence scorer, NDJSON formatter, patch generator |
| Platform units | 20+ | CVSS v3.1 formula, dedup fingerprinting + normalisation, gate pass/fail logic |
| Integration | 40+ | Full pipeline: agent stdout → parse → ingest → dedup → CVSS → gate result |

No database or live HTTP calls are required for any test suite. Agent tests use `respx` for httpx mocking; platform tests use in-memory SQLite via `factory-boy`.

---

## Production Checklist

1. Change `SECRET_KEY` to a strong random value: `openssl rand -hex 32`.
2. Change PostgreSQL password from `shadownet` in `docker-compose.yml` and `DATABASE_URL`.
3. Mount `reports_data` volume to persistent storage — PDF reports are written to `REPORTS_DIR`.
4. Mount `/var/run/docker.sock` in the worker container — required for sandbox container spawning.
5. Put a TLS-terminating reverse proxy (nginx, Caddy) in front of port 8000 before exposing publicly.
6. Set `ALLOW_OVERRIDE=false` in production if you don't want engineers to bypass the gate.
7. Set `ANTHROPIC_API_KEY` — without it the agent falls back to pattern-only hypothesis generation with no attack chaining.
