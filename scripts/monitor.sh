#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  ShadowNet — monitor.sh
#  Live-polls a scan and pretty-prints findings as they arrive.
#  Usage:
#    ./scripts/monitor.sh <scan-id>
#    ./scripts/monitor.sh <scan-id> --watch          # re-poll every 10s
#    ./scripts/monitor.sh                            # uses last scan from API
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

API_URL="${SHADOWNET_API_URL:-http://localhost:8000}"
SCAN_ID="${1:-}"
WATCH="${2:-}"

RED='\033[0;31m'; YELLOW='\033[1;33m'; GREEN='\033[0;32m'
CYAN='\033[0;36m'; MAGENTA='\033[0;35m'; BOLD='\033[1m'; NC='\033[0m'

sev_color() {
  case "$1" in
    critical) echo -e "${RED}${BOLD}CRITICAL${NC}" ;;
    high)     echo -e "${RED}HIGH${NC}" ;;
    medium)   echo -e "${YELLOW}MEDIUM${NC}" ;;
    low)      echo -e "${GREEN}LOW${NC}" ;;
    *)        echo -e "${CYAN}INFO${NC}" ;;
  esac
}

if [[ -z "$SCAN_ID" ]]; then
  SCAN_ID=$(curl -sf "$API_URL/api/v1/scans/?limit=1" | \
    python3 -c "import sys,json; d=json.load(sys.stdin); print(d[0]['id'] if d else '')" 2>/dev/null || true)
  [[ -z "$SCAN_ID" ]] && { echo "No scans found. Run: ./scripts/register-target.sh <url> --scan"; exit 1; }
  echo -e "${CYAN}[monitor]${NC} Monitoring latest scan: $SCAN_ID"
fi

print_scan() {
  local data
  data=$(curl -sf "$API_URL/api/v1/scans/$SCAN_ID" 2>/dev/null || echo "{}")
  local status target_id duration http_req
  status=$(echo "$data" | python3 -c "import sys,json; print(json.load(sys.stdin).get('status','unknown'))" 2>/dev/null)
  duration=$(echo "$data" | python3 -c "import sys,json; print(json.load(sys.stdin).get('duration_seconds','…'))" 2>/dev/null)
  http_req=$(echo "$data" | python3 -c "import sys,json; print(json.load(sys.stdin).get('http_requests_fired','…'))" 2>/dev/null)

  echo ""
  echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
  echo -e "  Scan ID:  ${CYAN}$SCAN_ID${NC}"
  echo -e "  Status:   ${BOLD}$status${NC}"
  echo -e "  Duration: ${duration}s   HTTP requests: $http_req"
  echo -e "${BOLD}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${NC}"
}

print_findings() {
  local findings
  findings=$(curl -sf "$API_URL/api/v1/findings/?scan_id=$SCAN_ID&limit=100" 2>/dev/null || echo "[]")
  local count
  count=$(echo "$findings" | python3 -c "import sys,json; print(len(json.load(sys.stdin)))" 2>/dev/null)

  if [[ "$count" -eq 0 ]]; then
    echo -e "  ${GREEN}No findings yet${NC}"
    return
  fi

  echo -e "  ${BOLD}Findings ($count):${NC}"
  echo "$findings" | python3 - <<'EOF'
import sys, json

findings = json.load(sys.stdin)
findings.sort(key=lambda f: f.get('cvss_score') or 0, reverse=True)

COLORS = {
    'critical': '\033[1;31m',
    'high':     '\033[0;31m',
    'medium':   '\033[1;33m',
    'low':      '\033[0;32m',
    'info':     '\033[0;36m',
}
NC = '\033[0m'
BOLD = '\033[1m'

for f in findings:
    sev = (f.get('severity') or 'info').lower()
    color = COLORS.get(sev, '')
    score = f.get('cvss_score')
    score_str = f"{score:.1f}" if score else "N/A"
    print(f"  {color}[{sev.upper():8}]{NC} CVSS {score_str:4}  {BOLD}{f['title']}{NC}")
    print(f"           {f.get('http_method','GET'):6} {f['endpoint']}", end="")
    if f.get('parameter'):
        print(f"  param={f['parameter']}", end="")
    print()
    if f.get('fix_pr_url'):
        print(f"           {color}↳ Fix PR: {f['fix_pr_url']}{NC}")
EOF
}

print_gate() {
  local gate
  gate=$(curl -sf "$API_URL/api/v1/gate/$SCAN_ID" 2>/dev/null || echo "{}")
  local passed reason
  passed=$(echo "$gate" | python3 -c "import sys,json; print(json.load(sys.stdin).get('passed','unknown'))" 2>/dev/null)
  reason=$(echo "$gate" | python3 -c "import sys,json; print(json.load(sys.stdin).get('reason','…'))" 2>/dev/null)

  echo ""
  if [[ "$passed" == "True" ]]; then
    echo -e "  ${GREEN}${BOLD}✓ GATE PASSED${NC}  $reason"
  elif [[ "$passed" == "False" ]]; then
    echo -e "  ${RED}${BOLD}✗ GATE BLOCKED${NC}  $reason"
  fi
  echo ""
  echo -e "  Report: ${CYAN}$API_URL/api/v1/reports/$SCAN_ID/download${NC}"
}

if [[ "$WATCH" == "--watch" ]]; then
  while true; do
    clear
    print_scan
    print_findings
    local_status=$(curl -sf "$API_URL/api/v1/scans/$SCAN_ID" 2>/dev/null | \
      python3 -c "import sys,json; print(json.load(sys.stdin).get('status',''))" 2>/dev/null)
    if [[ "$local_status" == "completed" || "$local_status" == "failed" ]]; then
      print_gate
      break
    fi
    echo -e "\n  ${CYAN}Refreshing in 10s… (Ctrl+C to stop)${NC}"
    sleep 10
  done
else
  print_scan
  print_findings
  local_status=$(curl -sf "$API_URL/api/v1/scans/$SCAN_ID" 2>/dev/null | \
    python3 -c "import sys,json; print(json.load(sys.stdin).get('status',''))" 2>/dev/null)
  [[ "$local_status" == "completed" || "$local_status" == "failed" ]] && print_gate
fi
