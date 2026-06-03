import uuid

import httpx
import structlog

from app.config import settings
from app.models.schemas import (
    AccessDecision,
    DecisionAction,
    EvaluateRequest,
    PolicyResult,
    RiskAssessment,
)
from app.services.auth_validator import AuthValidator
from app.services.context_engine import ContextEngine
from app.services.policy_engine import PolicyEngine
from app.services.risk_engine import RiskEngine

logger = structlog.get_logger()


class DecisionOrchestrator:
    def __init__(self) -> None:
        self.auth_validator = AuthValidator()
        self.context_engine = ContextEngine()
        self.risk_engine = RiskEngine()
        self.policy_engine = PolicyEngine()

    async def evaluate(self, request: EvaluateRequest) -> AccessDecision:
        trace_id = str(uuid.uuid4())

        async with httpx.AsyncClient() as client:
            auth = await self.auth_validator.validate_token(request.authorization or "", client)
            context = self.context_engine.build(
                auth=auth,
                source_ip=request.source_ip,
                user_agent=request.user_agent,
                path=request.path,
                method=request.method,
                host=request.host,
                device_fingerprint=request.device_fingerprint,
            )
            risk = self.risk_engine.assess(context)
            policy = await self.policy_engine.evaluate(context, risk, client)

        decision = self._resolve_decision(risk, policy)
        policy_id = policy.matched_policies[0] if policy.matched_policies else None

        result = AccessDecision(
            decision=decision,
            risk_score=risk.score,
            risk_tier=risk.tier,
            policy_id=policy_id,
            obligations=policy.obligations,
            ttl_seconds=settings.decision_cache_ttl_seconds,
            trace_id=trace_id,
            reason=self._decision_reason(decision, risk, policy),
            context=context,
        )

        logger.info(
            "decision.resolved",
            trace_id=trace_id,
            decision=decision.value,
            risk_score=risk.score,
            user=context.auth.username,
            path=context.resource.path,
        )
        return result

    def _resolve_decision(self, risk: RiskAssessment, policy: PolicyResult) -> DecisionAction:
        if policy.deny or risk.tier == "CRITICAL":
            return DecisionAction.BLOCK
        if policy.step_up_mfa:
            return DecisionAction.STEP_UP_MFA
        if policy.restrict or risk.tier == "HIGH":
            return DecisionAction.RESTRICT
        if policy.allow:
            return DecisionAction.ALLOW
        return DecisionAction.BLOCK

    def _decision_reason(self, decision: DecisionAction, risk: RiskAssessment, policy: PolicyResult) -> str:
        if decision == DecisionAction.BLOCK:
            return f"Access denied - risk tier {risk.tier}, policies: {policy.matched_policies}"
        if decision == DecisionAction.STEP_UP_MFA:
            return f"Step-up MFA required - risk score {risk.score}"
        if decision == DecisionAction.RESTRICT:
            return f"Restricted access - risk score {risk.score}"
        return "Access granted"