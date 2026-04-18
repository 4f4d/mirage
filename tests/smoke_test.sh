#!/usr/bin/env bash
# tests/smoke_test.sh
# Author: 4f4d
#
# Full end-to-end smoke test for a running MIRAGE deployment.
# Checks: containers up, ports open, backend API responds, event pipeline works.
#
# Usage:
#   bash tests/smoke_test.sh [HOST]
#   HOST defaults to localhost

set -euo pipefail

HOST="${1:-localhost}"
BACKEND="http://${HOST}:8000"
DASHBOARD="http://${HOST}:3000"
PASS=0
FAIL=0

# ── Helpers ───────────────────────────────────────────────────────────────────

green() { printf "\033[0;32m  ✓ %s\033[0m\n" "$1"; }
red()   { printf "\033[0;31m  ✗ %s\033[0m\n" "$1"; }

check() {
    local desc="$1"
    local result="$2"
    if [ "$result" = "0" ]; then
        green "$desc"
        PASS=$((PASS + 1))
    else
        red "$desc"
        FAIL=$((FAIL + 1))
    fi
}

require_cmd() {
    if ! command -v "$1" &>/dev/null; then
        echo "  [skip] $1 not installed — skipping related tests"
        return 1
    fi
    return 0
}

# ── Section 1: Docker containers ─────────────────────────────────────────────
echo ""
echo "── Section 1: Docker containers ──────────────────────────────"

for svc in cowrie opencanary backend dashboard; do
    state=$(docker inspect --format='{{.State.Status}}' "mirage-${svc}" 2>/dev/null || echo "missing")
    check "mirage-${svc} container is running (status=${state})" \
          "$([ "$state" = "running" ] && echo 0 || echo 1)"
done

# ── Section 2: Port exposure ──────────────────────────────────────────────────
echo ""
echo "── Section 2: Honeypot ports ─────────────────────────────────"

for port in 22 80 21 3306 6379; do
    timeout 2 bash -c "echo >/dev/tcp/${HOST}/${port}" 2>/dev/null
    check "Port ${port} is open" "$?"
done

# ── Section 3: Backend API ────────────────────────────────────────────────────
echo ""
echo "── Section 3: Backend API ─────────────────────────────────────"

if require_cmd curl; then
    # Health
    code=$(curl -s -o /dev/null -w "%{http_code}" "${BACKEND}/health" 2>/dev/null)
    check "GET /health returns 200" "$([ "$code" = "200" ] && echo 0 || echo 1)"

    # Events endpoint
    code=$(curl -s -o /dev/null -w "%{http_code}" "${BACKEND}/events" 2>/dev/null)
    check "GET /events returns 200" "$([ "$code" = "200" ] && echo 0 || echo 1)"

    # Sessions endpoint
    code=$(curl -s -o /dev/null -w "%{http_code}" "${BACKEND}/sessions" 2>/dev/null)
    check "GET /sessions returns 200" "$([ "$code" = "200" ] && echo 0 || echo 1)"
fi

# ── Section 4: Event pipeline ─────────────────────────────────────────────────
echo ""
echo "── Section 4: Event pipeline ──────────────────────────────────"

if require_cmd curl; then
    SESSION_ID="smoke-$(date +%s)"

    # Post a synthetic event
    post_code=$(curl -s -o /dev/null -w "%{http_code}" \
        -X POST "${BACKEND}/event" \
        -H "Content-Type: application/json" \
        -d "{
            \"event_id\": \"$(uuidgen 2>/dev/null || echo smoke-uuid)\",
            \"session_id\": \"${SESSION_ID}\",
            \"timestamp\": \"$(date -u +%Y-%m-%dT%H:%M:%SZ)\",
            \"src_ip\": \"203.0.113.99\",
            \"event_type\": \"login.success\",
            \"protocol\": \"ssh\",
            \"severity\": \"high\",
            \"username\": \"root\"
        }" 2>/dev/null)
    check "POST /event returns 200" "$([ "$post_code" = "200" ] && echo 0 || echo 1)"

    # Verify event appears in GET /events
    sleep 0.5
    events=$(curl -s "${BACKEND}/events?session_id=${SESSION_ID}" 2>/dev/null)
    check "Posted event appears in GET /events" \
          "$(echo "$events" | grep -q "$SESSION_ID" && echo 0 || echo 1)"

    # Verify session appears in GET /sessions
    sessions=$(curl -s "${BACKEND}/sessions" 2>/dev/null)
    check "Session appears in GET /sessions" \
          "$(echo "$sessions" | grep -q "$SESSION_ID" && echo 0 || echo 1)"

    # Verify report endpoint works
    report_code=$(curl -s -o /dev/null -w "%{http_code}" \
        "${BACKEND}/report/${SESSION_ID}" 2>/dev/null)
    check "GET /report/{session_id} returns 200" \
          "$([ "$report_code" = "200" ] && echo 0 || echo 1)"
fi

# ── Section 5: Dashboard ──────────────────────────────────────────────────────
echo ""
echo "── Section 5: Dashboard ───────────────────────────────────────"

if require_cmd curl; then
    code=$(curl -s -o /dev/null -w "%{http_code}" "${DASHBOARD}" 2>/dev/null)
    check "Dashboard HTTP returns 200" "$([ "$code" = "200" ] && echo 0 || echo 1)"
fi

# ── Section 6: Cowrie log file ────────────────────────────────────────────────
echo ""
echo "── Section 6: Cowrie log output ───────────────────────────────"

log_exists=$(docker exec mirage-cowrie ls /cowrie/var/log/cowrie/ 2>/dev/null | grep -c "cowrie" || echo 0)
check "Cowrie log directory has files" "$([ "$log_exists" -gt 0 ] && echo 0 || echo 1)"

# ── Section 7: Ollama (AI engine) ────────────────────────────────────────────
echo ""
echo "── Section 7: Ollama (AI engine) ──────────────────────────────"

if require_cmd curl; then
    ollama_code=$(curl -s -o /dev/null -w "%{http_code}" "http://localhost:11434/api/tags" 2>/dev/null)
    check "Ollama API reachable at :11434" "$([ "$ollama_code" = "200" ] && echo 0 || echo 1)"

    model_present=$(curl -s "http://localhost:11434/api/tags" 2>/dev/null | grep -c "qwen3.5" || echo 0)
    check "qwen3.5 model is pulled" "$([ "$model_present" -gt 0 ] && echo 0 || echo 1)"
fi

# ── Summary ───────────────────────────────────────────────────────────────────
echo ""
echo "── Results ────────────────────────────────────────────────────"
echo "  Passed: ${PASS}"
echo "  Failed: ${FAIL}"
echo ""

if [ "$FAIL" -gt 0 ]; then
    echo "  Some checks failed. Review output above."
    exit 1
else
    echo "  All checks passed. MIRAGE is healthy."
    exit 0
fi
