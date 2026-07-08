import os

from fastapi import FastAPI, Header, HTTPException

app = FastAPI(title="HR API", description="Protected demo application")

EMPLOYEES = [
    {"id": 1, "name": "Alice Martin", "department": "Engineering", "role": "Senior Developer"},
    {"id": 2, "name": "Bob Chen", "department": "HR", "role": "HR Manager"},
    {"id": 3, "name": "Carol Dupont", "department": "Finance", "role": "Analyst"},
]


@app.get("/health")
async def health():
    return {"status": "healthy", "app": os.getenv("APP_NAME", "HR API")}


@app.get("/employees")
async def list_employees(
    x_user_name: str | None = Header(default=None),
    x_user_roles: str | None = Header(default=None),
    x_aztsl_decision: str | None = Header(default=None),
):
    if x_aztsl_decision == "RESTRICT":
        raise HTTPException(status_code=403, detail="Restricted by AZTSL policy")

    return {
        "requested_by": x_user_name,
        "roles": x_user_roles.split(",") if x_user_roles else [],
        "decision": x_aztsl_decision,
        "employees": EMPLOYEES,
    }


@app.get("/employees/{employee_id}")
async def get_employee(employee_id: int, x_user_name: str | None = Header(default=None)):
    for emp in EMPLOYEES:
        if emp["id"] == employee_id:
            return {"requested_by": x_user_name, "employee": emp}
    raise HTTPException(status_code=404, detail="Employee not found")
