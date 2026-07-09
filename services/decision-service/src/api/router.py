from fastapi import APIRouter, Request, HTTPException, Response
from typing import Dict, Any
from src.pipeline.orchestrator import PipelineOrchestrator
from src.connectors.opa_client import OPAPolicyService

router = APIRouter()
orchestrator = PipelineOrchestrator()
opa_service = OPAPolicyService()

@router.post("/evaluate")
async def evaluate_request(request: Request):
    """
    Main evaluation endpoint for the Adaptive Trust Engine.
    Receives request context, calculates trust, and calls OPA.
    """
    try:
        body = await request.json()
    except Exception:
        body = {}
        
    # Build initial context from Gateway headers or body
    request_context = {
        "uri": request.headers.get("X-Original-URI", body.get("path", "/")),
        "method": request.headers.get("X-Original-Method", request.method),
        "client_ip": request.headers.get("X-Forwarded-For", body.get("source_ip", "0.0.0.0")).split(",")[0],
        "auth_header": request.headers.get("Authorization", body.get("authorization", ""))
    }
    
    # Run the pipeline
    trust_context = await orchestrator.execute(request_context)
    
    # Evaluate policy using OPA
    decision = await opa_service.evaluate(trust_context)
    
    # Determine appropriate HTTP response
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
