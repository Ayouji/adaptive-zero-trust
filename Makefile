.PHONY: up down build logs test-token test-decision test-opa

up:
	docker compose up -d --build

down:
	docker compose down

build:
	docker compose build

logs:
	docker compose logs -f decision-service gateway

test-token:
	powershell -File scripts/get-token.ps1 -Username alice -Password alice123

test-decision:
	curl -s -X POST http://localhost:8000/decision/evaluate \
		-H "Content-Type: application/json" \
		-d '{"source_ip":"10.0.0.1","path":"/hr/employees","method":"GET","user_agent":"Mozilla/5.0"}' | python -m json.tool

test-opa:
	curl -s -X POST http://localhost:8181/v1/data/aztsl/decision \
		-H "Content-Type: application/json" \
		-d '{"input":{"auth":{"authenticated":true,"roles":["employee"],"mfa_verified":true},"resource":{"path":"/hr/employees","method":"GET","sensitivity":"CONFIDENTIAL"},"risk":{"score":10,"tier":"LOW"}}}' | python -m json.tool
