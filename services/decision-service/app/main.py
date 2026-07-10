import logging
import time
from contextlib import asynccontextmanager

import httpx
import redis.asyncio as redis
import structlog
from fastapi import FastAPI, Request, Response
from fastapi.responses import JSONResponse
from prometheus_client import Counter, Histogram, generate_latest

from app.config import settings
from app.models.schemas import AccessDecision, DecisionAction, EvaluateRequest
from app.services.decision_orchestrator import DecisionOrchestrator

structlog.configure(
    processors=[
        structlog.processors.TimeStamper(fmt="iso"),
        structlog.processors.add_log_level,
        structlog.processors.JSONRenderer(),
    ],
    wrapper_class=structlog.make_filtering_bound_logger(
        getattr(logging, settings.log_level.upper(), logging.INFO)
    ),
)

DECISION_COUNTER = Counter(
    "aztsl_decisions_total",
    "Total access decisions",
    ["decision", "risk_tier"],
)
DECISION_LATENCY = Histogram(
    "aztsl_decision_duration_seconds",
    "Decision pipeline latency",
    buckets=(0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0),
)

orchestrator = DecisionOrchestrator()
redis_client: redis.Redis | None = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    global redis_client
    try:
        redis_client = redis.from_url(settings.redis_url, decode_responses=True)
        await redis_client.ping()
    except Exception:
        redis_client = None
    yield
    if redis_client:
        await redis_client.close()


app = FastAPI(
    title="AZTSL Decision Service",
    description="Adaptive Zero Trust Security Layer - access decision orchestrator",
    version="0.1.0",
    lifespan=lifespan,
)


@app.get("/health")
async def health():
    return {"status": "healthy", "service": "decision-service"}


@app.get("/ready")
async def ready():
    checks = {"redis": False, "opa": False}
    if redis_client:
        try:
            await redis_client.ping()
            checks["redis"] = True
        except Exception:
            pass
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(f"{settings.opa_url}/health", timeout=3.0)
            checks["opa"] = resp.status_code == 200
    except Exception:
        pass

    ready_status = checks["opa"]
    status_code = 200 if ready_status else 503
    return JSONResponse(
        content={"status": "ready" if ready_status else "not_ready", "checks": checks},
        status_code=status_code,
    )


@app.get("/metrics")
async def metrics():
    return Response(content=generate_latest(), media_type="text/plain")


@app.get("/auth/verify")
async def auth_verify(request: Request):
    start = time.perf_counter()
    evaluate_req = _request_to_evaluate(request)
    decision = await orchestrator.evaluate(evaluate_req)
    DECISION_LATENCY.observe(time.perf_counter() - start)
    DECISION_COUNTER.labels(
        decision=decision.decision.value, risk_tier=decision.risk_tier
    ).inc()

    if decision.decision == DecisionAction.ALLOW:
        return Response(status_code=200, headers=_decision_headers(decision))
    if decision.decision == DecisionAction.ALLOW_WITH_MONITORING:
        return Response(
            status_code=200, 
            headers={**_decision_headers(decision), "X-AZTSL-Monitoring": "true"}
        )
    if decision.decision == DecisionAction.READ_ONLY:
        return Response(
            status_code=200,
            headers={**_decision_headers(decision), "X-AZTSL-Restrict": "true"},
        )
    if decision.decision == DecisionAction.REQUIRE_MFA:
        return JSONResponse(
            status_code=401,
            content={"error": "step_up_mfa_required", "trace_id": decision.trace_id},
            headers={"X-AZTSL-Decision": "REQUIRE_MFA"},
        )

    return JSONResponse(
        status_code=403,
        content={"error": "access_denied", "trace_id": decision.trace_id},
        headers={"X-AZTSL-Decision": "DENY"},
    )


@app.post("/decision/evaluate", response_model=AccessDecision)
async def evaluate_decision(body: EvaluateRequest):
    start = time.perf_counter()
    decision = await orchestrator.evaluate(body)
    DECISION_LATENCY.observe(time.perf_counter() - start)
    DECISION_COUNTER.labels(
        decision=decision.decision.value, risk_tier=decision.risk_tier
    ).inc()
    return decision


def _request_to_evaluate(request: Request) -> EvaluateRequest:
    forwarded = request.headers.get("X-Forwarded-For", "")
    source_ip = forwarded.split(",")[0].strip() if forwarded else (
        request.client.host if request.client else "0.0.0.0"
    )
    return EvaluateRequest(
        authorization=request.headers.get("Authorization"),
        source_ip=source_ip,
        user_agent=request.headers.get("User-Agent"),
        path=request.headers.get("X-Original-URI", request.url.path),
        method=request.headers.get("X-Original-Method", request.method),
        host=request.headers.get("Host"),
        device_fingerprint=request.headers.get("X-Device-Fingerprint"),
    )


def _decision_headers(decision: AccessDecision) -> dict[str, str]:
    headers = {
        "X-AZTSL-Decision": decision.decision.value,
        "X-AZTSL-Risk-Score": str(decision.risk_score),
        "X-AZTSL-Risk-Tier": decision.risk_tier,
        "X-AZTSL-Trace-Id": decision.trace_id,
    }
    if decision.context and decision.context.auth.user_id:
        headers["X-User-Id"] = decision.context.auth.user_id
    if decision.context and decision.context.auth.username:
        headers["X-User-Name"] = decision.context.auth.username
    if decision.context:
        headers["X-User-Roles"] = ",".join(decision.context.auth.roles)
    return headers