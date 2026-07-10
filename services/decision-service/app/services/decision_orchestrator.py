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
from app.services.alert_engine import AlertEngine
from app.services.explainability import ExplainabilityBuilder
from app.services.audit_logger import AuditLogger

logger = structlog.get_logger()


class DecisionOrchestrator:
    def __init__(self) -> None:
        self.auth_validator = AuthValidator()
        self.context_engine = ContextEngine()
        self.risk_engine = RiskEngine()
        self.policy_engine = PolicyEngine()
        self.alert_engine = AlertEngine()
        self.audit_logger = AuditLogger()

    async def evaluate(self, request: EvaluateRequest) -> AccessDecision:
        trace_id = str(uuid.uuid4())

        from app.db import AsyncSessionLocal
        
        async with AsyncSessionLocal() as db_session:
            async with httpx.AsyncClient() as client:
                auth = await self.auth_validator.validate_token(request.authorization or "", client)
                context = await self.context_engine.build(
                    db=db_session,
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
                
                # Check for alerts
                await self.alert_engine.evaluate_and_alert(db_session, context, risk)

        decision = self._resolve_decision(risk, policy)
        policy_id = policy.matched_policies[0] if policy.matched_policies else None
        reason = self._decision_reason(decision, risk, policy)
        explainability = ExplainabilityBuilder.build(decision, risk, policy, reason)

        result = AccessDecision(
            decision=decision,
            risk_score=risk.score,
            risk_tier=risk.tier,
            policy_id=policy_id,
            obligations=policy.obligations,
            ttl_seconds=settings.decision_cache_ttl_seconds,
            trace_id=trace_id,
            reason=reason,
            context=context,
            # We will attach explainability in a new field on AccessDecision
        )
        
        # Inject explainability dynamically for now since AccessDecision model might not have it yet
        result.explainability = explainability
        
        # Log decision to Postgres and OpenSearch
        await self.audit_logger.log_decision(db_session, result)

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
            return DecisionAction.DENY
        if policy.require_mfa:
            return DecisionAction.REQUIRE_MFA
        if policy.read_only or risk.tier == "HIGH":
            return DecisionAction.READ_ONLY
        if policy.allow_with_monitoring:
            return DecisionAction.ALLOW_WITH_MONITORING
        if policy.allow:
            return DecisionAction.ALLOW
        return DecisionAction.DENY

    def _decision_reason(self, decision: DecisionAction, risk: RiskAssessment, policy: PolicyResult) -> str:
        if decision == DecisionAction.DENY:
            return f"Access denied - risk tier {risk.tier}, policies: {policy.matched_policies}"
        if decision == DecisionAction.REQUIRE_MFA:
            return f"Step-up MFA required - risk score {risk.score}"
        if decision == DecisionAction.READ_ONLY:
            return f"Read-only access - risk score {risk.score}"
        if decision == DecisionAction.ALLOW_WITH_MONITORING:
            return f"Access granted with monitoring - risk score {risk.score}"
        return "Access granted"