import os

from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="Admin Panel", description="Protected admin application")

SYSTEM_STATS = {
    "active_users": 142,
    "pending_alerts": 7,
    "policy_violations_24h": 3,
    "avg_risk_score": 22.4,
}


@app.get("/health")
async def health():
    return {"status": "healthy", "app": os.getenv("APP_NAME", "Admin Panel")}


@app.get("/dashboard")
async def dashboard(
    x_user_name: str | None = Header(default=None),
    x_user_roles: str | None = Header(default=None),
):
    roles = x_user_roles.split(",") if x_user_roles else []
    if "admin" not in roles:
        raise HTTPException(status_code=403, detail="Admin role required")

    return {
        "requested_by": x_user_name,
        "roles": roles,
        "stats": SYSTEM_STATS,
    }


@app.get("/policies")
async def list_policies(x_user_roles: str | None = Header(default=None)):
    roles = x_user_roles.split(",") if x_user_roles else []
    if "admin" not in roles:
        raise HTTPException(status_code=403, detail="Admin role required")

    return {
        "policies": [
            {"id": "deny_by_default", "status": "active"},
            {"id": "require_mfa", "status": "active"},
            {"id": "risk_based_access", "status": "active"},
            {"id": "contractor_restrictions", "status": "active"},
        ]
    }
