# ShadowNet — Dev 1 / Dev 2 Interface Contract

This document defines the **exact JSON contract** between Dev 1's agent
and Dev 2's platform. Both sides must implement to this spec.
Pin this early — changing it mid-project breaks the entire pipeline.

---

## Output format

Dev 1's agent writes to **stdout** only.
Each finding is one line of JSON (newline-delimited, NDJSON).
The final line is a `SUMMARY:` line (not JSON — prefixed).

```
{finding_json}\n
{finding_json}\n
...
SUMMARY:{summary_json}\n
```

---

## Finding JSON schema

```json
{
  "vuln_type": "sqli",
  "title": "SQL Injection in user search endpoint",
  "endpoint": "/api/v1/users/search",
  "http_method": "GET",
  "parameter": "q",
  "payload": "' OR 1=1--",
  "evidence": "HTTP 200 — response contains 4821 user rows instead of 0",
  "description": "The q parameter is interpolated directly into a raw SQL query without parameterization.",
  "suggested_fix": "Use parameterized queries: cursor.execute('SELECT * FROM users WHERE name = %s', (q,))",
  "confidence": 0.97,
  "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L"
}
```

### Field reference

| Field | Type | Required | Notes |
|-------|------|----------|-------|
| `vuln_type` | string | ✅ | One of: `sqli`, `xss`, `broken_auth`, `api_leak`, `idor`, `ssrf`, `xxe`, `ssti`, `path_traversal`, `open_redirect`, `csrf`, `other` |
| `title` | string | ✅ | Short human-readable title, max 512 chars |
| `endpoint` | string | ✅ | Full path e.g. `/api/v1/users/search` |
| `http_method` | string | ❌ | GET, POST, PUT, etc. Default: GET |
| `parameter` | string | ❌ | The vulnerable parameter name |
| `payload` | string | ❌ | The exact payload used |
| `evidence` | string | ❌ | HTTP response snippet or proof |
| `description` | string | ❌ | Full technical description |
| `suggested_fix` | string | ❌ | Code-level fix suggestion |
| `confidence` | float | ❌ | 0.0–1.0. Default: 1.0 |
| `cvss_vector` | string | ❌ | Full CVSS v3.1 vector string. If omitted, Dev 2 computes a default for the vuln_type |

---

## Summary line schema

```
SUMMARY:{"http_requests": 1432, "modules_run": ["sqli", "xss", "broken_auth", "api_leak"], "duration_seconds": 312}
```

| Field | Type | Notes |
|-------|------|-------|
| `http_requests` | int | Total HTTP requests fired |
| `modules_run` | list[str] | Which attack modules ran |
| `duration_seconds` | int | Agent-measured runtime |

---

## Environment variables Dev 1 reads

| Variable | Required | Description |
|----------|----------|-------------|
| `SHADOWNET_TARGET_URL` | ✅ | Target mirror URL inside sandbox, e.g. `http://shadownet-target-abc123:8080` |
| `SHADOWNET_SCAN_ID` | ✅ | UUID of the scan — include in log output |
| `SHADOWNET_OUTPUT_DIR` | ❌ | Dir for auxiliary output (patch files, screenshots). Default: `/output` |
| `SHADOWNET_SCOPE_ENDPOINT` | ❌ | If set, only attack this endpoint (targeted re-scan) |
| `SHADOWNET_SCOPE_MODULES` | ❌ | Comma-separated list of modules to run, e.g. `sqli,xss` |
| `SHADOWNET_SCOPE_PAYLOAD_HINT` | ❌ | Payload from original finding — use as starting point |

---

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | Success — findings (if any) already written to stdout |
| `1` | Fatal error — scan did not complete |
| `2` | Partial — scan completed some modules, stderr has detail |

---

## Fix patch files (optional enhancement)

If Dev 1's agent can generate a code fix, write it to:
```
/output/fix-{finding_fingerprint}.patch
```
Dev 2's PR generator will apply this patch when creating the fix branch.
If no patch file exists, Dev 2 opens the PR with the `suggested_fix` text
as a description instead.

---

## Versioning

This contract is versioned via the `SHADOWNET_CONTRACT_VERSION` env var.
Current version: **`1.0`**

Both sides must check this at startup and fail loudly on mismatch.
