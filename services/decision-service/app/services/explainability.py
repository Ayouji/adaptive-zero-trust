from app.models.schemas import DecisionAction, RiskAssessment, PolicyResult

class ExplainabilityBuilder:
    @staticmethod
    def build(decision: DecisionAction, risk: RiskAssessment, policy: PolicyResult, reason: str) -> dict:
        return {
            "decision": decision.value,
            "reason": reason,
            "applied_policies": policy.matched_policies,
            "obligations": policy.obligations,
            "risk_components": {
                "score": risk.score,
                "tier": risk.tier,
                "factors": risk.factors,
            },
            "trust_components": {
                "trust_score": risk.trust_score,
                "confidence_score": risk.confidence_score,
                "device_score": risk.device_score,
                "behavior_score": risk.behavior_score,
                "geo_score": risk.geo_score,
                "historical_score": risk.historical_score
            }
        }
