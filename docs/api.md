# Adaptive Trust Engine API

The Adaptive Trust Engine provides a single primary endpoint designed to evaluate the context of every incoming HTTP request and return an authorization decision.

## `POST /evaluate` (or `GET/POST /auth/verify`)

Evaluates a request context and returns an authorization decision based on Zero Trust principles.

### Request Headers
The engine expects Nginx to forward the following original client headers:
- `X-Forwarded-For`: The original client IP.
- `X-Original-URI`: The requested URI.
- `X-Original-Method`: The HTTP method (GET, POST).
- `Authorization`: The Keycloak Bearer JWT.
- `X-Device-Fingerprint`: (Optional) Device identity token.

### Response Codes
- `200 OK`: Access granted (`ALLOW`).
- `401 Unauthorized`: Authentication missing or `STEP_UP_MFA` required.
- `403 Forbidden`: Access denied by policy (`DENY`).

### Injected Response Headers
When `200 OK` is returned, the engine injects the following headers to propagate identity and telemetry to the backend:
- `X-User-Id`: The UUID of the authenticated user.
- `X-User-Name`: The username of the authenticated user.
- `X-User-Roles`: A comma-separated list of roles.
- `X-AZTSL-Trace-Id`: A unique UUID for distributed tracing.
- `X-AZTSL-Decision`: `ALLOW`.
- `X-AZTSL-Trust-Score`: The calculated trust score (0-100).
- `X-AZTSL-Risk-Score`: The calculated risk score (0-100).
- `X-AZTSL-Confidence-Score`: The reliability of the evaluation (0-100).
- `X-AZTSL-Policy`: The matched OPA policy rules.

## `GET /health`
Returns the operational status of the Adaptive Trust Engine and its downstream dependencies (PostgreSQL, OPA).
