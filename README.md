# Adaptive Zero Trust Security Layer (AZTSL)

Production-grade Zero Trust security platform scaffold.

## Quick Start (Linux / Ubuntu)

```bash
cp .env.example .env
chmod +x scripts/fix-encoding.sh && ./scripts/fix-encoding.sh
docker compose up -d --build
```

If you see UTF-16 errors (`\x00` or `control characters are not allowed`), run `scripts/fix-encoding.sh` first.

## Services

| Service | URL | Credentials |
|---------|-----|-------------|
| Gateway | http://localhost | - |
| Keycloak | http://localhost:8080 | admin / admin |
| Decision API | http://localhost:8000/docs | - |
| HR API | http://localhost/hr/ | JWT required |
| Grafana | http://localhost:3000 | admin / admin |

## Test users (realm aztsl)

| User | Password | Role |
|------|----------|------|
| alice | alice123 | employee |
| bob | bob123 | contractor |
| admin | admin123 | admin |

## Get token

```bash
chmod +x scripts/get-token.sh
./scripts/get-token.sh alice alice123
curl -H "Authorization: Bearer <token>" http://localhost/hr/employees
```

## API endpoints

- GET /health - liveness
- GET /ready - readiness
- GET /auth/verify - gateway auth_request
- POST /decision/evaluate - full pipeline test


sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 && sudo usermod -aG docker ubuntu && sudo systemctl enable --now docker


ssh-keygen -t rsa -b 4096 -f ~/.ssh/github_actions -N ""
cat ~/.ssh/github_actions.pub >> ~/.ssh/authorized_keys
cat ~/.ssh/github_actions
