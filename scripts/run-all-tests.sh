#!/usr/bin/env bash

# Adaptive Zero Trust Security Layer - E2E Validation Suite
# This script executes 10 test scenarios to validate the decision engine logic.

set -eo pipefail

# Configuration
API_URL="http://localhost:8000/decision/evaluate"
KEYCLOAK_URL="http://localhost:8080"
REALM="aztsl"
CLIENT_ID="aztsl-gateway"
CLIENT_SECRET="aztsl-gateway-secret-dev"

RESULTS_DIR="tests/results"
REPORT_FILE="$RESULTS_DIR/report.md"

# Setup directories
mkdir -p "$RESULTS_DIR"
rm -f "$RESULTS_DIR"/*.json

# Initialize Report
echo "# AZTSL MVP 2 Test Report" > "$REPORT_FILE"
echo "**Execution Date:** $(date)" >> "$REPORT_FILE"
echo "" >> "$REPORT_FILE"
echo "| Scenario | Expected | Actual | Status |" >> "$REPORT_FILE"
echo "|---|---|---|---|" >> "$REPORT_FILE"

# Stats
TOTAL=0
PASSED=0
FAILED=0

# Helper: Fetch JWT Token
get_token() {
    local username=$1
    local password=$2
    local token=$(curl -s -X POST "$KEYCLOAK_URL/realms/$REALM/protocol/openid-connect/token" \
        -H "Content-Type: application/x-www-form-urlencoded" \
        -d "grant_type=password" \
        -d "client_id=$CLIENT_ID" \
        -d "client_secret=$CLIENT_SECRET" \
        -d "username=$username" \
        -d "password=$password" | jq -r '.access_token // empty')
    echo "$token"
}

# Helper: Execute Scenario
run_test() {
    local index=$1
    local name=$2
    local expected_decision=$3
    local token=$4
    local payload=$5
    
    local filename=$(printf "%02d_%s.json" "$index" "$name" | tr ' ' '_')
    local filepath="$RESULTS_DIR/$filename"

    echo -e "\e[1;34m====================================================\e[0m"
    echo -e "\e[1;36mScenario $index: $name\e[0m"
    echo -e "\e[1;34m====================================================\e[0m"
    
    # Inject token into payload if provided
    if [ -n "$token" ]; then
        payload=$(echo "$payload" | jq --arg t "Bearer $token" '.authorization = $t')
    fi
    
    # Execute API request
    curl -s -X POST "$API_URL" -H "Content-Type: application/json" -d "$payload" > "$filepath"
    
    # Check if jq can parse it
    if ! jq -e . "$filepath" > /dev/null 2>&1; then
        echo -e "\e[1;31mError: API returned invalid JSON. Content:\e[0m"
        cat "$filepath"
        echo ""
        local decision="ERROR"
    else
        # Pretty print response
        jq . "$filepath"
        
        # Extract fields
        local decision=$(jq -r '.decision' "$filepath")
        local policy_id=$(jq -r '.policy_id // "N/A"' "$filepath")
        local risk_score=$(jq -r '.risk_score' "$filepath")
        local risk_tier=$(jq -r '.risk_tier' "$filepath")
        local trust_score=$(jq -r '.explainability.trust_components.trust_score // 0' "$filepath")
        local confidence_score=$(jq -r '.explainability.trust_components.confidence_score // 0' "$filepath")
        local reason=$(jq -r '.explainability.reason // .reason // "N/A"' "$filepath")
        
        echo -e "\e[1;33m--- Extracted Results ---\e[0m"
        echo -e "Decision         : \e[1m$decision\e[0m"
        echo "Policy ID        : $policy_id"
        echo "Risk Score       : $risk_score ($risk_tier)"
        echo "Trust Score      : $trust_score"
        echo "Confidence Score : $confidence_score"
        echo "Reason           : $reason"
    fi
    
    # Evaluate Pass/Fail (Supports Regex for expected like "REQUIRE_MFA|ALLOW_WITH_MONITORING")
    local status="FAIL"
    if echo "$decision" | grep -Eq "^($expected_decision)$" 2>/dev/null; then
        status="PASS"
        PASSED=$((PASSED + 1))
        echo -e "\e[1;32mSTATUS: PASS\e[0m\n"
    else
        FAILED=$((FAILED + 1))
        echo -e "\e[1;31mSTATUS: FAIL (Expected: $expected_decision | Got: $decision)\e[0m\n"
    fi
    TOTAL=$((TOTAL + 1))
    
    # Append to markdown report
    echo "| $name | \`$expected_decision\` | \`$decision\` | $status |" >> "$REPORT_FILE"
}

echo -e "\e[1;32mInitializing Tests...\e[0m"
EMPLOYEE_TOKEN=$(get_token "alice" "alice123")
ADMIN_TOKEN=$(get_token "admin" "admin123")

if [ -z "$EMPLOYEE_TOKEN" ] || [ -z "$ADMIN_TOKEN" ]; then
    echo -e "\e[1;31mFATAL: Could not retrieve tokens from Keycloak. Is Keycloak running?\e[0m"
    exit 1
fi

# 1. Anonymous request
run_test 1 "Anonymous_Request" "DENY" "" '{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/data",
    "method": "GET"
}'

# 2. Employee accessing HR endpoint
run_test 2 "Employee_HR_Access" "ALLOW" "$EMPLOYEE_TOKEN" '{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/hr/employees",
    "method": "GET"
}'

# 3. Admin accessing Admin endpoint
run_test 3 "Admin_Admin_Access" "ALLOW" "$ADMIN_TOKEN" '{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# 4. Employee accessing Admin endpoint
run_test 4 "Employee_Admin_Access" "DENY" "$EMPLOYEE_TOKEN" '{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# 5. Invalid JWT
run_test 5 "Invalid_JWT" "DENY" "eyJhbGciOiJSUzI1NiIsInR5cCIgOiAiSldUIn0.invalid" '{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/hr/employees",
    "method": "GET"
}'

# 6. Expired JWT
run_test 6 "Expired_JWT" "DENY" "eyJhbGciOiJSUzI1NiIsInR5cCIgOiAiSldUIn0.eyJleHAiOjEwMDAwLCJzdWIiOiJhbGljZSJ9.invalid" '{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/hr/employees",
    "method": "GET"
}'

# 7. Unknown Device
# Different user agent triggering device fingerprint mismatch for the same user
run_test 7 "Unknown_Device" "REQUIRE_MFA|ALLOW_WITH_MONITORING" "$ADMIN_TOKEN" '{
    "source_ip": "1.1.1.1",
    "user_agent": "Mozilla/5.0 (iPhone; CPU iPhone OS 16_0 like Mac OS X)",
    "path": "/api/admin",
    "method": "GET"
}'

# 8. Impossible Travel
# Request from a different country IP directly after US requests
run_test 8 "Impossible_Travel" "REQUIRE_MFA|DENY" "$ADMIN_TOKEN" '{
    "source_ip": "202.96.128.86",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# 9. TOR/VPN request
# Simulating access from a high-risk ASN or Tor IP
run_test 9 "TOR_VPN_Request" "DENY|REQUIRE_MFA" "$ADMIN_TOKEN" '{
    "source_ip": "185.220.101.1",
    "user_agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120.0.0.0",
    "path": "/api/admin",
    "method": "GET"
}'

# 10. High Risk request
# Combined anomalies: Unknown device + anomalous IP
run_test 10 "High_Risk_Request" "DENY" "$ADMIN_TOKEN" '{
    "source_ip": "185.220.101.1",
    "user_agent": "curl/7.68.0",
    "path": "/api/admin",
    "method": "GET"
}'

echo -e "\e[1;36m=================================\e[0m"
echo -e "\e[1;36mTOTAL TESTS : $TOTAL\e[0m"
if [ "$PASSED" -eq "$TOTAL" ]; then
    echo -e "\e[1;32mPASSED      : $PASSED\e[0m"
else
    echo -e "\e[1;32mPASSED      : $PASSED\e[0m"
    echo -e "\e[1;31mFAILED      : $FAILED\e[0m"
fi
echo -e "\e[1;36m=================================\e[0m"

echo "Report generated at $REPORT_FILE"
