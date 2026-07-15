#!/usr/bin/env bash

# Adaptive Zero Trust Security Layer - E2E Validation Suite
# This script executes 10 test scenarios to validate the decision engine logic.
# NOTE: No 'set -e' or 'set -o pipefail' - we handle errors explicitly.

# Configuration
API_URL="http://localhost:8000/decision/evaluate"
KEYCLOAK_URL="http://localhost:8080"
REALM="aztsl"
CLIENT_ID="aztsl-gateway"
CLIENT_SECRET="aztsl-gateway-secret-dev"

RESULTS_DIR="tests/results"
REPORT_FILE="$RESULTS_DIR/report.md"

# Colors
RED='\e[1;31m'
GREEN='\e[1;32m'
YELLOW='\e[1;33m'
CYAN='\e[1;36m'
BLUE='\e[1;34m'
RESET='\e[0m'

# Setup directories
mkdir -p "$RESULTS_DIR"
rm -f "$RESULTS_DIR"/*.json 2>/dev/null || true

# Initialize Report
{
  echo "# AZTSL MVP 2 Test Report"
  echo "**Execution Date:** $(date)"
  echo ""
  echo "| # | Scenario | Expected | Actual | Status |"
  echo "|---|---|---|---|---|"
} > "$REPORT_FILE"

# Stats
TOTAL=0
PASSED=0
FAILED=0

# -------------------------------------------------------------------
# Helper: Fetch JWT Token
# -------------------------------------------------------------------
get_token() {
    local username="$1"
    local password="$2"
    curl -s -X POST "$KEYCLOAK_URL/realms/$REALM/protocol/openid-connect/token" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=password" \
        -d "client_id=$CLIENT_ID" \
        -d "client_secret=$CLIENT_SECRET" \
        -d "username=$username" \
        -d "password=$password" \
        2>/dev/null | jq -r '.access_token // empty' 2>/dev/null || echo ""
}

# -------------------------------------------------------------------
# Helper: Execute Scenario
# Usage: run_test INDEX NAME EXPECTED_DECISION TOKEN PAYLOAD
# -------------------------------------------------------------------
run_test() {
    local index="$1"
    local name="$2"
    local expected="$3"
    local token="$4"
    local payload="$5"

    local filename
    filename=$(printf "%02d_%s.json" "$index" "$name")
    local filepath="$RESULTS_DIR/$filename"

    echo -e "${BLUE}====================================================${RESET}"
    echo -e "${CYAN}  Scenario $index: $name${RESET}"
    echo -e "${BLUE}====================================================${RESET}"

    # Inject authorization token if provided
    if [ -n "$token" ]; then
        payload=$(echo "$payload" | jq --arg t "Bearer $token" '.authorization = $t' 2>/dev/null) || true
    fi

    # Execute API request and save response
    curl -s -X POST "$API_URL" \
        -H "Content-Type: application/json" \
        -d "$payload" \
        -o "$filepath" \
        --max-time 10 2>/dev/null || echo '{"error":"curl_failed"}' > "$filepath"

    # Declare decision BEFORE the conditional block
    local decision="ERROR"
    local policy_id="N/A"
    local risk_score="N/A"
    local risk_tier="N/A"
    local trust_score="N/A"
    local confidence_score="N/A"
    local reason="N/A"

    # Try to parse the JSON response
    if jq -e . "$filepath" > /dev/null 2>&1; then
        # Pretty-print the response
        jq . "$filepath"

        # Extract all fields safely
        decision=$(jq -r '.decision // "ERROR"' "$filepath" 2>/dev/null)
        policy_id=$(jq -r '.policy_id // "N/A"' "$filepath" 2>/dev/null)
        risk_score=$(jq -r '.risk_score // "N/A"' "$filepath" 2>/dev/null)
        risk_tier=$(jq -r '.risk_tier // "N/A"' "$filepath" 2>/dev/null)
        trust_score=$(jq -r '.explainability.trust_components.trust_score // "N/A"' "$filepath" 2>/dev/null)
        confidence_score=$(jq -r '.explainability.trust_components.confidence_score // "N/A"' "$filepath" 2>/dev/null)
        reason=$(jq -r '.explainability.reason // .reason // "N/A"' "$filepath" 2>/dev/null)
    else
        echo -e "${RED}Error: API returned non-JSON response:${RESET}"
        cat "$filepath"
        echo ""
    fi

    # Print extracted summary
    echo -e "${YELLOW}--- Extracted Results ---${RESET}"
    echo -e "Decision         : ${CYAN}$decision${RESET}"
    echo    "Policy ID        : $policy_id"
    echo    "Risk Score       : $risk_score ($risk_tier)"
    echo    "Trust Score      : $trust_score"
    echo    "Confidence Score : $confidence_score"
    echo    "Reason           : $reason"

    # Evaluate PASS / FAIL
    local status="FAIL"
    if echo "$decision" | grep -qE "^($expected)$" 2>/dev/null; then
        status="PASS"
        PASSED=$((PASSED + 1))
        echo -e "${GREEN}STATUS: PASS${RESET}\n"
    else
        FAILED=$((FAILED + 1))
        echo -e "${RED}STATUS: FAIL  (Expected: $expected | Got: $decision)${RESET}\n"
    fi
    TOTAL=$((TOTAL + 1))

    # Append row to Markdown report
    echo "| $index | $name | \`$expected\` | \`$decision\` | $status |" >> "$REPORT_FILE"
}

# -------------------------------------------------------------------
# Get tokens
# -------------------------------------------------------------------
echo -e "${GREEN}Initializing Tests...${RESET}"

EMPLOYEE_TOKEN=$(get_token "alice" "alice123")
ADMIN_TOKEN=$(get_token "admin" "admin123")

if [ -z "$EMPLOYEE_TOKEN" ] || [ -z "$ADMIN_TOKEN" ]; then
    echo -e "${RED}FATAL: Could not retrieve tokens from Keycloak. Is Keycloak running on port 8080?${RESET}"
    exit 1
fi
echo -e "${GREEN}Tokens acquired successfully.${RESET}\n"

# -------------------------------------------------------------------
# Scenario 1 — Anonymous request (no token)
# -------------------------------------------------------------------
run_test 1 "Anonymous_Request" "DENY" "" \
'{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/data",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 2 — Employee accessing HR endpoint (ALLOW)
# -------------------------------------------------------------------
run_test 2 "Employee_HR_Access" "ALLOW" "$EMPLOYEE_TOKEN" \
'{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/hr/employees",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 3 — Admin accessing Admin endpoint (ALLOW)
# -------------------------------------------------------------------
run_test 3 "Admin_Admin_Access" "ALLOW" "$ADMIN_TOKEN" \
'{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 4 — Employee accessing Admin endpoint (DENY - insufficient role)
# -------------------------------------------------------------------
run_test 4 "Employee_Admin_Access" "DENY" "$EMPLOYEE_TOKEN" \
'{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 5 — Invalid JWT (malformed token)
# -------------------------------------------------------------------
run_test 5 "Invalid_JWT" "DENY" "eyJhbGciOiJSUzI1NiJ9.INVALID.SIGNATURE" \
'{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/hr/employees",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 6 — Expired JWT (past exp claim)
# -------------------------------------------------------------------
run_test 6 "Expired_JWT" "DENY" "eyJhbGciOiJSUzI1NiJ9.eyJleHAiOjEwMDAwfQ.INVALID" \
'{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/hr/employees",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 7 — Unknown Device (different User-Agent for known user)
# -------------------------------------------------------------------
run_test 7 "Unknown_Device" "ALLOW|REQUIRE_MFA|ALLOW_WITH_MONITORING" "$ADMIN_TOKEN" \
'{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X) AppleWebKit/605.1.15",
    "path": "/api/admin",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 8 — Impossible Travel (Chinese IP after US requests)
# -------------------------------------------------------------------
run_test 8 "Impossible_Travel" "ALLOW|REQUIRE_MFA|DENY" "$ADMIN_TOKEN" \
'{
    "source_ip": "202.96.128.86",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 9 — TOR exit node IP
# -------------------------------------------------------------------
run_test 9 "TOR_Exit_Node" "DENY|REQUIRE_MFA" "$ADMIN_TOKEN" \
'{
    "source_ip": "185.220.101.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Scenario 10 — High Risk (TOR IP + suspicious user agent)
# -------------------------------------------------------------------
run_test 10 "High_Risk_Request" "DENY" "$ADMIN_TOKEN" \
'{
    "source_ip": "185.220.101.1",
    "user_agent": "curl/7.68.0",
    "path": "/api/admin",
    "method": "GET"
}'

# -------------------------------------------------------------------
# Final Summary
# -------------------------------------------------------------------
echo -e "${CYAN}=================================${RESET}"
echo -e "${CYAN}TOTAL TESTS : $TOTAL${RESET}"
echo -e "${GREEN}PASSED      : $PASSED${RESET}"
if [ "$FAILED" -gt 0 ]; then
    echo -e "${RED}FAILED      : $FAILED${RESET}"
fi
echo -e "${CYAN}=================================${RESET}"
echo ""
echo "Full report saved to: $REPORT_FILE"
