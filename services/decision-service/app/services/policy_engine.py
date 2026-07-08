import structlog

from app.config import settings
from app.models.schemas import ContextEnvelope, PolicyResult, RiskAssessment

logger = structlog.get_logger()


class PolicyEngine:
    async def evaluate(self, context: ContextEnvelope, risk: RiskAssessment, client) -> PolicyResult:
        input_doc = {
            "auth": context.auth.model_dump(),
            "device": context.device.model_dump(),
            "network": context.network.model_dump(),
            "temporal": context.temporal.model_dump(),
            "resource": context.resource.model_dump(),
            "behavioral": context.behavioral,
            "risk": {"score": risk.score, "tier": risk.tier},
        }

        try:
            response = await client.post(
                f"{settings.opa_url}/v1/data/aztsl/decision",
                json={"input": input_doc},
                timeout=5.0,
            )
            response.raise_for_status()
            result = response.json().get("result", {})
            return PolicyResult(
                allow=bool(result.get("allow")),
                step_up_mfa=bool(result.get("step_up_mfa")),
                restrict=bool(result.get("restrict")),
                deny=bool(result.get("deny")),
                matched_policies=result.get("matched_policies", []),
                obligations=result.get("obligations", []),
            )
        except Exception as exc:
            logger.error("policy.opa_error", error=str(exc))
            return PolicyResult(deny=True, matched_policies=["fallback_deny_on_opa_error"])