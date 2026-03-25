# ShadowNet — Autonomous Red Team Agent

> Hacks your own product before real hackers do.

ShadowNet is a fully autonomous penetration testing platform. Give it a deployed app URL and it:
- Crawls your entire app the way a hacker would
- Generates AI-driven attack hypotheses per endpoint
- Executes SQL injection, XSS, broken auth, API leaks, SSRF, IDOR, path traversal, SSTI, open redirect
- Verifies every finding (false positive filter) before reporting
- Scores each finding with CVSS v3.1
- Generates a full PDF pen-test report
- Opens fix PRs on GitHub automatically
- Blocks CI/CD deployments when high-severity issues are found
- Re-scans automatically after fix PRs merge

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
└───────────┬────────────────────────────────────────────────────────-┘
            │ Celery task
┌───────────▼─────────────────────────────────────────────────────────┐
│  Celery Worker                                                       │
│  run_scan → sandbox → ingest → report → PR → notify                │
└───────────┬─────────────────────────────────────────────────────────┘
            │ docker run --network=isolated
┌───────────▼─────────────────────────────────────────────────────────┐
│  Docker Sandbox  (isolated bridge network, no internet)             │
│  ┌────────────────────┐  ┌──────────────────────────────────────┐  │
│  │  Target Mirror     │  │  Agent Container                     │  │
│  │  (clone of app)    │  │  ┌──────────────────────────────┐   │  │
│  │                    │◄─┤  │  Spider + JSRenderer         │   │  │
│  └────────────────────┘  │  │  HypothesisGenerator (LLM)   │   │  │
│                           │  │  SQLi XSS BrokenAuth APILeak │   │  │
│                           │  │  SSRF IDOR PathTrav SSTI     │   │  │
│                           │  │  FP Filter + CVSS Scorer     │   │  │
│                           │  │  NDJSON → stdout             │   │  │
│                           │  └──────────────────────────────┘   │  │
│                           └──────────────────────────────────────┘  │
└─────────────────────────────────────────────────────────────────────┘
            │ NDJSON findings
┌───────────▼─────────────────────────────────────────────────────────┐
│  PostgreSQL                                                          │
│  targets · scans · findings · reports · webhooks · schedules        │
└───────────┬─────────────────────────────────────────────────────────┘
            │
   ┌────────┴──────────┬──────────────────┐
   ▼                   ▼                  ▼
PDF Report        GitHub Fix PR      Slack / PagerDuty
(WeasyPrint)      (PyGithub)         (webhooks)
```

---

## Repository structure

```
shadownet/
├── agent/                        ← Dev 1: AI red team brain
│   ├── agent.py                  Main entrypoint + orchestration
│   ├── core/
│   │   ├── config.py             Reads SHADOWNET_* env vars
│   │   ├── models.py             Finding model (Dev 2 contract)
│   │   └── target.py             Target, Endpoint, Parameter
│   ├── crawler/
│   │   ├── spider.py             HTTP crawler + OpenAPI/GraphQL/JS discovery
│   │   ├── js_renderer.py        Playwright headless XHR discovery
│   │   └── auth.py               Form login, JWT, CSRF
│   ├── reasoning/
│   │   ├── llm.py                Anthropic API client
│   │   ├── hypotheses.py         Per-endpoint LLM attack hypothesis generation
│   │   └── planner.py            Multi-step attack chaining + replanning
│   ├── modules/
│   │   ├── base.py               BaseModule, shared HTTP client
│   │   ├── sqli.py               Error-based, boolean-blind, time-based
│   │   ├── xss.py                Reflected + stored, context-aware
│   │   ├── broken_auth.py        JWT alg:none, unprotected endpoints, weak creds
│   │   ├── api_leak.py           Secrets, stack traces, env files, internal IPs
│   │   └── extras.py             SSRF, IDOR, path traversal, SSTI, open redirect
│   ├── regression/
│   │   └── confidence.py         False-positive filter + confidence scorer
│   ├── output/
│   │   └── formatter.py          NDJSON emitter + patch file writer
│   ├── tests/test_agent.py       Unit tests (respx mocked HTTP)
│   ├── Dockerfile
│   └── requirements.txt
│
├── platform/                     ← Dev 2: orchestration & reporting
│   ├── api/
│   │   ├── main.py               FastAPI app + lifespan
│   │   └── routes/
│   │       ├── targets.py        CRUD for scan targets
│   │       ├── scans.py          Trigger + poll scans
│   │       ├── findings.py       List, update status, trigger PRs
│   │       ├── reports.py        Download PDF / markdown
│   │       ├── gate.py           CI/CD pass/fail endpoint
│   │       └── webhooks.py       Webhook subscription CRUD
│   ├── core/
│   │   ├── config.py             All settings via pydantic-settings
│   │   ├── database.py           Async SQLAlchemy engine
│   │   └── models.py             Full ORM schema (8 tables)
│   ├── sandbox/manager.py        Docker sandbox lifecycle
│   ├── findings/
│   │   ├── dedup.py              Fingerprinting + deduplication
│   │   └── repository.py         All findings DB operations
│   ├── reports/
│   │   ├── cvss.py               CVSS v3.1 full implementation
│   │   ├── generator.py          Markdown + PDF report generator
│   │   └── templates/report.md.j2
│   ├── github/pr_generator.py    Fix branch + PR creation
│   ├── notifications/webhooks.py  Slack, PagerDuty, Jira, generic
│   ├── worker/tasks.py           All Celery tasks
│   ├── migrations/               Alembic schema migrations
│   ├── tests/test_platform.py    Platform unit tests
│   ├── alembic.ini
│   ├── docker/
│   │   ├── platform.Dockerfile
│   │   └── worker.Dockerfile
│   └── requirements.txt
│
├── tests/
│   └── test_integration.py       Cross-system integration tests (8 sections)
│
├── scripts/
│   ├── deploy.sh                 Full deploy: build → migrate → start
│   ├── test.sh                   Run all test suites + static checks
│   ├── register-target.sh        Register a target + trigger first scan
│   └── monitor.sh                Live-poll scan status and findings
│
├── docker/
│   └── nginx-stub/               Local dev target mirror
│
├── .github/
│   └── workflows/shadownet.yml   GitHub Actions CI/CD gate
│
├── docker-compose.yml            Unified compose (all services)
├── .env.example                  All environment variables documented
└── .gitignore
```

---

## Quick start

### Prerequisites
- Docker Engine 24+ and Docker Compose V2
- An Anthropic API key (`sk-ant-...`)
- Optional: GitHub personal access token for fix PRs

### Step 1 — Configure

```bash
cp .env.example .env
```

Edit `.env` and fill in at minimum:
```
ANTHROPIC_API_KEY=sk-ant-your-key-here
```

### Step 2 — Deploy

```bash
./scripts/deploy.sh
```

This builds the agent image, builds the platform images, starts postgres + redis, runs migrations, and starts the API + worker + beat services.

### Step 3 — Register a target

```bash
./scripts/register-target.sh https://staging.myapp.com \
  --name "My App Staging" \
  --repo my-org/my-repo \
  --fail-on high \
  --scan
```

### Step 4 — Monitor

```bash
./scripts/monitor.sh <scan-id> --watch
```

Or use the API directly:
```bash
# Poll status
curl http://localhost:8000/api/v1/scans/<scan-id>

# Get gate result
curl http://localhost:8000/api/v1/gate/<scan-id>

# Download PDF report
curl http://localhost:8000/api/v1/reports/<scan-id>/download -o report.pdf
```

---

## CI/CD integration

Copy `.github/workflows/shadownet.yml` to your app repository, then add these secrets:

| Secret | Value |
|--------|-------|
| `SHADOWNET_API_URL` | URL of your ShadowNet instance, e.g. `https://shadownet.yourcompany.com` |
| `SHADOWNET_API_TOKEN` | API token (set via `SECRET_KEY` in `.env`) |
| `SHADOWNET_TARGET_ID` | UUID from `POST /api/v1/targets/` |

Every push to `main` / `staging` will:
1. Trigger a full autonomous scan
2. Wait for completion (up to 90 min)
3. Block the deployment if findings meet the severity threshold
4. Comment on the PR with a findings summary
5. Upload the PDF report as a build artifact

---

## Running tests

```bash
# All tests + static checks
./scripts/test.sh

# Specific suites
./scripts/test.sh --static       # syntax + contract validation only
./scripts/test.sh --agent        # agent unit tests (needs pytest + respx)
./scripts/test.sh --platform     # platform unit tests (needs pytest)
./scripts/test.sh --integration  # cross-system integration tests

# Install test deps first
pip install pytest pytest-asyncio pytest-cov respx httpx
```

### What the tests cover

| Suite | Tests | Coverage |
|-------|-------|----------|
| Static | 47 | Syntax, contract enum parity, field presence |
| Logic | 8 | CVSS formula, dedup, gate pass/fail |
| Agent units | 50+ | All 9 modules, FP filter, scorer, formatter |
| Platform units | 20+ | CVSS engine, dedup, gate, report summary |
| Integration | 40+ | Full pipeline: agent→parse→score→dedup→gate |

---

## Environment variables

| Variable | Required | Description |
|----------|----------|-------------|
| `ANTHROPIC_API_KEY` | ✅ | Powers the LLM hypothesis generator and planner |
| `DATABASE_URL` | ✅ | PostgreSQL asyncpg URL |
| `REDIS_URL` | ✅ | Redis for Celery broker + result backend |
| `AGENT_IMAGE` | ✅ | Docker image tag for the agent. Default: `shadownet-agent:latest` |
| `SHADOWNET_CONTRACT_VERSION` | ✅ | Must be `1.0` on both agent and platform |
| `GITHUB_TOKEN` | ❌ | GitHub PAT for fix PR creation |
| `SLACK_WEBHOOK_URL` | ❌ | Slack incoming webhook for alerts |
| `PAGERDUTY_ROUTING_KEY` | ❌ | PagerDuty events key (criticals only) |
| `DEFAULT_FAIL_SEVERITY` | ❌ | Gate threshold. Default: `high` |
| `SANDBOX_CPU_LIMIT` | ❌ | CPU cores for each agent container. Default: `0.5` |
| `SANDBOX_MEMORY_LIMIT` | ❌ | Memory for each agent container. Default: `512m` |
| `SANDBOX_TIMEOUT_SECONDS` | ❌ | Max scan duration. Default: `3600` |
| `AUTO_RESCAN_ON_FIX` | ❌ | Re-scan after fix PR merges. Default: `true` |
| `SCHEDULER_ENABLED` | ❌ | Enable nightly scheduled scans. Default: `true` |
| `NIGHTLY_SCAN_CRON` | ❌ | Cron expression for scheduled scans. Default: `0 2 * * *` |

---

## Dev 1 / Dev 2 contract

The agent (Dev 1) and platform (Dev 2) communicate through a strict NDJSON contract
defined in `platform/DEV1_CONTRACT.md`. The key rules:

- Agent writes one JSON finding per stdout line
- Final stdout line is `SUMMARY:{...json...}`
- All logs go to stderr (platform never reads stderr)
- `SHADOWNET_SCOPE_*` env vars enable targeted re-scans
- Exit code 0 = success, non-zero = error

The integration test suite (`tests/test_integration.py`) validates this contract
automatically on every commit.
