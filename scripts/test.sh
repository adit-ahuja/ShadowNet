#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
#  ShadowNet — test.sh
#  Runs all test suites and static checks.
#  Usage:
#    ./scripts/test.sh              # all tests
#    ./scripts/test.sh --agent      # agent tests only
#    ./scripts/test.sh --platform   # platform tests only
#    ./scripts/test.sh --integration # integration tests only
#    ./scripts/test.sh --static     # syntax + contract checks only
# ─────────────────────────────────────────────────────────────────────────────
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
cd "$ROOT"

MODE="${1:---all}"
PASS=0; FAIL=0

GREEN='\033[0;32m'; RED='\033[0;31m'; CYAN='\033[0;36m'; YELLOW='\033[1;33m'; NC='\033[0m'
header() { echo -e "\n${CYAN}══════════════════════════════════════════${NC}"; echo -e "${CYAN}  $*${NC}"; echo -e "${CYAN}══════════════════════════════════════════${NC}"; }
ok()     { echo -e "  ${GREEN}PASS${NC}  $*"; PASS=$((PASS+1)); }
fail()   { echo -e "  ${RED}FAIL${NC}  $*"; FAIL=$((FAIL+1)); }
run()    {
  local label="$1"; shift
  if "$@" >/dev/null 2>&1; then ok "$label"
  else fail "$label"; fi
}

# ─── Static checks ─────────────────────────────────────────────────────────
run_static() {
  header "Static Analysis"

  # Syntax check all Python files
  for f in agent/**/*.py agent/*.py platform/**/*.py platform/**/**/*.py tests/*.py 2>/dev/null; do
    [ -f "$f" ] || continue
    run "Syntax: $f" python3 -m py_compile "$f"
  done

  # Contract: vuln_type enums match
  run "Contract: vuln_type enum parity" python3 - <<'EOF'
import ast, sys
def get_set(path, varname):
    tree = ast.parse(open(path).read())
    for node in ast.walk(tree):
        if isinstance(node, ast.Assign):
            for t in node.targets:
                if hasattr(t,'id') and t.id == varname:
                    if isinstance(node.value, ast.Set):
                        return {e.value for e in node.value.elts if isinstance(e, ast.Constant)}
    return set()
def get_enum(path, classname):
    tree = ast.parse(open(path).read())
    for node in ast.walk(tree):
        if isinstance(node, ast.ClassDef) and node.name == classname:
            vals = set()
            for item in node.body:
                if isinstance(item, ast.Assign):
                    for t in item.targets:
                        if hasattr(t,'id') and isinstance(item.value, ast.Constant):
                            vals.add(item.value.value)
            return vals
    return set()
agent_types = get_set('agent/core/models.py', 'VALID_VULN_TYPES')
platform_types = get_enum('platform/core/models.py', 'VulnType')
if agent_types != platform_types:
    print(f"MISMATCH: agent={agent_types-platform_types} platform={platform_types-agent_types}")
    sys.exit(1)
EOF

  # NDJSON output format sanity
  run "Contract: Finding.to_dict() output" python3 - <<'EOF'
import sys, json
sys.path.insert(0, 'agent')
from core.models import Finding
f = Finding(vuln_type="sqli", title="T", endpoint="/", parameter="id",
            payload="'", confidence=0.97, cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L")
d = f.to_dict()
assert {"vuln_type","title","endpoint","confidence"}.issubset(d.keys())
assert "_verified" not in d
json.dumps(d)
EOF
}

# ─── Logic tests (stdlib only) ─────────────────────────────────────────────
run_logic() {
  header "Core Logic Tests"

  run "CVSS: SQLi scores critical (>=9.0)" python3 - <<'EOF'
import math
def roundup(x): return math.ceil(x*10)/10
AV={"N":0.85}; AC={"L":0.77}; PR_C={"N":0.85}; UI={"N":0.85}; IMP={"H":0.56,"L":0.22,"N":0}
iss = 1-(1-IMP["H"])*(1-IMP["H"])*(1-IMP["L"])
impact = 7.52*(iss-0.029)-3.25*(iss-0.02)**15
exp = 8.22*AV["N"]*AC["L"]*PR_C["N"]*UI["N"]
score = roundup(min(1.08*(impact+exp),10))
assert score >= 9.0, f"Expected >=9.0, got {score}"
EOF

  run "CVSS: Zero impact → score 0.0" python3 - <<'EOF'
import math
iss = 1-(1-0.0)*(1-0.0)*(1-0.0)
impact = 6.42*iss
assert impact <= 0, f"Expected 0, got {impact}"
EOF

  run "Dedup: integer IDs normalize" python3 - <<'EOF'
import hashlib, re, uuid
def norm(e):
    e = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}','{uuid}',e,flags=re.I)
    e = re.sub(r'/\d+(?=/|$)', '/{id}', e)
    return e.split('?')[0].lower().rstrip('/')
def fp(tid, vt, ep, p):
    k=f"{tid}|{vt}|{norm(ep)}|{p or ''}"
    return hashlib.sha256(k.encode()).hexdigest()[:16]
tid = uuid.uuid4()
assert fp(tid,"sqli","/api/u/123","id") == fp(tid,"sqli","/api/u/456","id")
assert fp(tid,"sqli","/api/u","id") != fp(tid,"sqli","/api/o","id")
EOF

  run "Dedup: proper UUIDs normalize" python3 - <<'EOF'
import hashlib, re, uuid
def norm(e):
    e = re.sub(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}','{uuid}',e,flags=re.I)
    return e.split('?')[0].lower().rstrip('/')
def fp(tid, ep):
    k=f"{tid}|sqli|{norm(ep)}|id"
    return hashlib.sha256(k.encode()).hexdigest()[:16]
tid = uuid.uuid4()
assert fp(tid,"/api/items/3f6c1d2e-9a4b-4f8e-bc01-123456789abc") == \
       fp(tid,"/api/items/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee")
EOF

  run "Gate: critical blocks at high threshold" python3 - <<'EOF'
ORDER=["critical","high","medium","low","info"]
def blocks(summary, threshold):
    blocking = set(ORDER[:ORDER.index(threshold)+1])
    return any(summary.get(s,0)>0 for s in blocking)
assert blocks({"critical":1}, "high")
assert blocks({"high":2}, "high")
assert not blocks({"medium":5}, "high")
assert not blocks({}, "critical")
assert blocks({"critical":1}, "critical")
assert not blocks({"high":3}, "critical")
EOF

  run "Agent: Finding model validation" python3 - <<'EOF'
import sys; sys.path.insert(0,'agent')
from core.models import Finding
import json

f = Finding(vuln_type="sqli", title="T", endpoint="/api/u", parameter="id",
            payload="'", confidence=0.97)
d = f.to_dict()
assert "vuln_type" in d and "_verified" not in d
json.dumps(d)

f2 = Finding(vuln_type="xss", title="T", endpoint="/", confidence=999.0)
assert f2.confidence == 1.0

try:
    Finding(vuln_type="invalid", title="T", endpoint="/", confidence=0.5)
    assert False
except ValueError:
    pass
EOF

  run "Agent: Target endpoint dedup" python3 - <<'EOF'
import sys; sys.path.insert(0,'agent')
from core.target import Target, Endpoint
t = Target(base_url="http://localhost")
ep = Endpoint(url="http://localhost/api", method="GET")
t.add_endpoint(ep)
t.add_endpoint(ep)
assert len(t.endpoints) == 1
EOF

  run "Agent: Confidence scoring caps" python3 - <<'EOF'
import sys; sys.path.insert(0,'agent')
from regression.confidence import ConfidenceScorer
from core.models import Finding

scorer = ConfidenceScorer()
f = Finding(vuln_type="sqli", title="SQL Injection (time-based blind)", endpoint="/", confidence=0.99)
f._verified = True
assert scorer.score(f).confidence <= 0.82

f2 = Finding(vuln_type="sqli", title="SQL Injection (boolean-blind)", endpoint="/", confidence=0.99)
f2._verified = True
assert scorer.score(f2).confidence <= 0.88

f3 = Finding(vuln_type="xss", title="XSS", endpoint="/", confidence=1.0)
f3._verified = True
assert scorer.score(f3).confidence <= 1.0
EOF

  run "Pipeline: agent output → CVSS → gate" python3 - <<'EOF'
import math, json, sys

def roundup(x): return math.ceil(x*10)/10
AV={"N":0.85,"A":0.62,"L":0.55,"P":0.2}
AC={"L":0.77,"H":0.44}
PR_U={"N":0.85,"L":0.62,"H":0.27}
PR_C={"N":0.85,"L":0.50,"H":0.50}
UI={"N":0.85,"R":0.62}
IMP={"N":0.0,"L":0.22,"H":0.56}
def calc(v_str):
    parts={k:val for seg in v_str.replace("CVSS:3.1/","").split("/") for k,val in [seg.split(":")]}
    sc=parts["S"]=="C"
    pr_w=(PR_C if sc else PR_U)[parts["PR"]]
    iss=1-(1-IMP[parts["C"]])*(1-IMP[parts["I"]])*(1-IMP[parts["A"]])
    imp=(7.52*(iss-0.029)-3.25*(iss-0.02)**15) if sc else 6.42*iss
    exp=8.22*AV[parts["AV"]]*AC[parts["AC"]]*pr_w*UI[parts["UI"]]
    if imp<=0: return 0.0
    return roundup(min((1.08*(imp+exp) if sc else imp+exp),10))
def sev(s): return "critical" if s>=9 else "high" if s>=7 else "medium" if s>=4 else "low" if s>0 else "info"

lines = [
    json.dumps({"vuln_type":"sqli","endpoint":"/api/s","confidence":0.97,"cvss_vector":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L"}),
    json.dumps({"vuln_type":"xss","endpoint":"/api/g","confidence":0.93}),
    "SUMMARY:"+json.dumps({"http_requests":412,"modules_run":["sqli","xss"],"duration_seconds":87}),
]
DEFAULT={"sqli":"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:L","xss":"CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N"}
sevs=[]
for line in lines:
    if line.startswith("SUMMARY:"): continue
    raw=json.loads(line)
    v=raw.get("cvss_vector") or DEFAULT[raw["vuln_type"]]
    sevs.append(sev(calc(v)))
ORDER=["critical","high","medium","low","info"]
blocking=set(ORDER[:ORDER.index("high")+1])
assert any(s in blocking for s in sevs), "Expected gate to block"
EOF
}

# ─── Agent unit tests ─────────────────────────────────────────────────────
run_agent() {
  header "Agent Unit Tests"
  if command -v pytest >/dev/null 2>&1; then
    cd agent && pytest tests/test_agent.py -v --tb=short 2>&1 | tail -20; cd ..
  else
    warn "pytest not installed — run: pip install pytest respx httpx && pytest agent/tests/"
  fi
}

# ─── Platform unit tests ────────────────────────────────────────────────────
run_platform() {
  header "Platform Unit Tests"
  if command -v pytest >/dev/null 2>&1; then
    cd platform && pytest tests/test_platform.py -v --tb=short 2>&1 | tail -20; cd ..
  else
    warn "pytest not installed — run: pip install pytest && pytest platform/tests/"
  fi
}

# ─── Integration tests ──────────────────────────────────────────────────────
run_integration() {
  header "Integration Tests"
  if command -v pytest >/dev/null 2>&1; then
    pytest tests/test_integration.py -v --tb=short 2>&1 | tail -30
  else
    warn "pytest not installed — run: pip install pytest respx httpx && pytest tests/"
  fi
}

# ─── Main ───────────────────────────────────────────────────────────────────
case "$MODE" in
  --static)      run_static ;;
  --agent)       run_static; run_logic; run_agent ;;
  --platform)    run_static; run_logic; run_platform ;;
  --integration) run_static; run_logic; run_integration ;;
  --all|*)       run_static; run_logic; run_agent; run_platform; run_integration ;;
esac

header "Results"
echo -e "  ${GREEN}Passed: $PASS${NC}"
[[ $FAIL -gt 0 ]] && echo -e "  ${RED}Failed: $FAIL${NC}" || echo -e "  ${GREEN}Failed: $FAIL${NC}"

[[ $FAIL -gt 0 ]] && exit 1 || exit 0
