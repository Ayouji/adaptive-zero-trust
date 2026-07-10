#!/usr/bin/env bash
# Obtain a Keycloak access token for API testing
USERNAME="${1:-alice}"
PASSWORD="${2:-alice123}"
KEYCLOAK_URL="${KEYCLOAK_URL:-http://localhost:8080}"
REALM="${KEYCLOAK_REALM:-aztsl}"
CLIENT_ID="${KEYCLOAK_CLIENT_ID:-aztsl-gateway}"
CLIENT_SECRET="${KEYCLOAK_CLIENT_SECRET:-aztsl-gateway-secret-dev}"

TOKEN=$(curl -s -X POST "$KEYCLOAK_URL/realms/$REALM/protocol/openid-connect/token" \
  -H "Content-Type: application/x-www-form-urlencoded" \
  -d "grant_type=password" \
  -d "client_id=$CLIENT_ID" \
  -d "client_secret=$CLIENT_SECRET" \
  -d "username=$USERNAME" \
  -d "password=$PASSWORD" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

echo "Access Token:"
echo "$TOKEN"
echo ""
echo "Example:"
echo "curl -H \"Authorization: Bearer $TOKEN\" http://localhost/hr/employees"
