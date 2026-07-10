from fastapi import APIRouter, Request, HTTPException, Response
from typing import Dict, Any
from src.pipeline.orchestrator import PipelineOrchestrator
from src.connectors.opa_client import OPAPolicyService

router = APIRouter()
orchestrator = PipelineOrchestrator()
opa_service = OPAPolicyService()

@router.api_route("/auth/verify", methods=["GET", "POST", "PUT", "DELETE"])
async def auth_verify(request: Request):
    """
    Endpoint for Nginx auth_request.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
        
    request_context = {
        "uri": request.headers.get("X-Original-URI", body.get("path", "/")),
        "method": request.headers.get("X-Original-Method", request.method),
        "client_ip": request.headers.get("X-Forwarded-For", body.get("source_ip", "0.0.0.0")).split(",")[0],
        "auth_header": request.headers.get("Authorization", body.get("authorization", ""))
    }
    
    trust_context = await orchestrator.execute(request_context)
    decision = await opa_service.evaluate(trust_context)
    
    headers = {
        "X-AZTSL-Decision": "ALLOW" if decision.get("allow") else "DENY",
        "X-AZTSL-Trust-Score": str(trust_context.trust_score)
    }
    
    if decision.get("allow"):
        return Response(status_code=200, headers=headers)
    elif decision.get("step_up_mfa"):
        headers["X-AZTSL-Decision"] = "STEP_UP_MFA"
        return Response(status_code=401, headers=headers, content='{"error": "step_up_mfa_required"}')
    else:
        return Response(status_code=403, headers=headers, content='{"error": "access_denied"}')

@router.post("/evaluate")
async def evaluate_request(request: Request):
    return await auth_verify(request)

