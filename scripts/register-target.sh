#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  ShadowNet — register-target.sh
#  Registers a target URL with the platform and optionally triggers a scan.
#  Usage:
#    ./scripts/register-target.sh https://staging.myapp.com
#    ./scripts/register-target.sh https://staging.myapp.com --scan
#    ./scripts/register-target.sh https://staging.myapp.com \
#        --name "My App Staging" \
#        --repo my-org/my-repo \
#        --fail-on high \
#        --scan
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

API_URL="${SHADOWNET_API_URL:-http://localhost:8000}"
TARGET_URL="${1:-}"
[[ -z "$TARGET_URL" ]] && { echo "Usage: $0 <target-url> [options]"; exit 1; }
shift

# Parse optional flags
NAME=""
REPO=""
FAIL_ON="high"
RUN_SCAN=false

while [[ $# -gt 0 ]]; do
  case $1 in
    --name)    NAME="$2"; shift 2 ;;
    --repo)    REPO="$2"; shift 2 ;;
    --fail-on) FAIL_ON="$2"; shift 2 ;;
    --scan)    RUN_SCAN=true; shift ;;
    *) echo "Unknown flag: $1"; exit 1 ;;
  esac
done

[[ -z "$NAME" ]] && NAME="$(echo "$TARGET_URL" | sed 's|https\?://||' | cut -d'/' -f1)"

echo "[shadownet] Registering target: $TARGET_URL"

PAYLOAD=$(cat <<EOF
{
  "url": "$TARGET_URL",
  "name": "$NAME",
  "github_repo": "$REPO",
  "fail_on_severity": "$FAIL_ON"
}
EOF
)

RESPONSE=$(curl -sf -X POST "$API_URL/api/v1/targets/" \
  -H "Content-Type: application/json" \
  -d "$PAYLOAD")

TARGET_ID=$(echo "$RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
echo "[shadownet] Target registered — ID: $TARGET_ID"
echo "            Name: $NAME"
echo "            Fail on: $FAIL_ON"
[[ -n "$REPO" ]] && echo "            GitHub: $REPO"

# Save target ID for subsequent commands
echo "$TARGET_ID" > .shadownet-target-id
echo "[shadownet] Target ID saved to .shadownet-target-id"

if [[ "$RUN_SCAN" == true ]]; then
  echo ""
  echo "[shadownet] Triggering initial scan..."
  SCAN_RESPONSE=$(curl -sf -X POST "$API_URL/api/v1/scans/" \
    -H "Content-Type: application/json" \
    -d "{\"target_id\": \"$TARGET_ID\"}")
  SCAN_ID=$(echo "$SCAN_RESPONSE" | python3 -c "import sys,json; print(json.load(sys.stdin)['id'])")
  echo "[shadownet] Scan started — ID: $SCAN_ID"
  echo "[shadownet] Poll status:  curl $API_URL/api/v1/scans/$SCAN_ID"
  echo "[shadownet] Gate result:  curl $API_URL/api/v1/gate/$SCAN_ID"
  echo "[shadownet] Report:       curl $API_URL/api/v1/reports/$SCAN_ID/download"
fi
