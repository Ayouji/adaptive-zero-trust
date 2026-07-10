from fastapi import APIRouter, Request, HTTPException, Response
from typing import Dict, Any
from src.pipeline.orchestrator import PipelineOrchestrator
from src.connectors.opa_client import OPAPolicyService

router = APIRouter()
orchestrator = PipelineOrchestrator()
opa_service = OPAPolicyService()

from src.core.logger import get_logger
import time

logger = get_logger("aztsl.decision")

@router.api_route("/auth/verify", methods=["GET", "POST", "PUT", "DELETE"])
async def auth_verify(request: Request):
    """
    Endpoint for Nginx auth_request.
    """
    start_time = time.perf_counter()
    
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
    
    import uuid
    trace_id = str(uuid.uuid4())
    
    identity = trust_context.identity
    risk_score = 100.0 - trust_context.trust_score
    applied_policy = ",".join(decision.get("matched_policies", []))
    decision_result = "ALLOW" if decision.get("allow") else "DENY"
    
    headers = {
        "X-AZTSL-Trace-Id": trace_id,
        "X-AZTSL-Decision": decision_result,
        "X-AZTSL-Trust-Score": str(trust_context.trust_score),
        "X-AZTSL-Risk-Score": str(risk_score),
        "X-AZTSL-Confidence-Score": str(trust_context.confidence_score),
        "X-AZTSL-Policy": applied_policy,
        "X-User-Id": str(identity.get("user_id", "")),
        "X-User-Name": str(identity.get("username", "")),
        "X-User-Roles": ",".join(identity.get("roles", []))
    }
    
    latency_seconds = (time.perf_counter() - start_time)
    latency_ms = round(latency_seconds * 1000, 2)
    
    # Update Prometheus Metrics
    from src.core.metrics import REQUESTS_TOTAL, DECISION_LATENCY, TRUST_SCORE_GAUGE, RISK_SCORE_GAUGE, CONFIDENCE_SCORE_GAUGE
    REQUESTS_TOTAL.labels(decision=decision_result, resource=request_context["uri"]).inc()
    DECISION_LATENCY.observe(latency_seconds)
    TRUST_SCORE_GAUGE.set(trust_context.trust_score)
    RISK_SCORE_GAUGE.set(risk_score)
    CONFIDENCE_SCORE_GAUGE.set(trust_context.confidence_score)
    
    # Structured Log
    logger.info(
        "authorization_decision",
        trace_id=trace_id,
        user=identity.get("username", "guest"),
        roles=identity.get("roles", []),
        resource=request_context["uri"],
        method=request_context["method"],
        client_ip=request_context["client_ip"],
        trust_score=trust_context.trust_score,
        risk_score=risk_score,
        confidence_score=trust_context.confidence_score,
        decision=decision_result,
        applied_policy=applied_policy,
        latency_ms=latency_ms
    )
    
    # Persist to Postgres in background
    import asyncio
    from src.repositories.audit_log import AuditLogRepository
    from src.connectors.opensearch_client import opensearch_client
    
    log_data = {
        "trace_id": trace_id,
        "identity": identity,
        "request_context": request_context,
        "trust_score": trust_context.trust_score,
        "risk_score": risk_score,
        "confidence_score": trust_context.confidence_score,
        "decision": decision_result,
        "applied_policy": applied_policy,
        "latency_ms": latency_ms,
        "raw_context": trust_context.model_dump()
    }
    
    asyncio.create_task(AuditLogRepository.create_log(**log_data))
    asyncio.create_task(opensearch_client.index_decision(log_data))
    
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

