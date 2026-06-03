import structlog

from app.config import settings
from app.models.schemas import ContextEnvelope, RiskAssessment

logger = structlog.get_logger()


class RiskEngine:
    RULE_WEIGHTS = {
        "unauthenticated": 100,
        "no_mfa": 30,
        "off_hours": 15,
        "unknown_geo": 20,
        "contractor_restricted_resource": 25,
        "admin_path_non_admin": 40,
        "write_on_high_sensitivity": 20,
        "missing_device_fingerprint": 10,
        "tor_or_vpn": 35,
    }

    def assess(self, context: ContextEnvelope) -> RiskAssessment:
        factors: list[dict] = []
        score = 0

        if not context.auth.authenticated:
            score += self._add_factor(factors, "unauthenticated", "No valid authentication")

        if context.auth.authenticated and not context.auth.mfa_verified:
            score += self._add_factor(factors, "no_mfa", "MFA not verified in token")

        if not context.temporal.is_business_hours:
            score += self._add_factor(factors, "off_hours", "Access outside business hours")

        if context.behavioral.get("unknown_geo"):
            score += self._add_factor(factors, "unknown_geo", "Source from unknown geography")

        if context.network.is_vpn or context.network.is_tor:
            score += self._add_factor(factors, "tor_or_vpn", "VPN or Tor detected")

        if "contractor" in context.auth.roles and context.resource.sensitivity in ("RESTRICTED", "CONFIDENTIAL"):
            score += self._add_factor(factors, "contractor_restricted_resource", "Contractor accessing sensitive resource")

        if context.resource.path.startswith("/admin") and "admin" not in context.auth.roles:
            score += self._add_factor(factors, "admin_path_non_admin", "Non-admin accessing admin path")

        if context.resource.method in ("POST", "PUT", "PATCH", "DELETE") and context.resource.sensitivity in ("CONFIDENTIAL", "RESTRICTED"):
            score += self._add_factor(factors, "write_on_high_sensitivity", "Write operation on sensitive resource")

        if not context.device.fingerprint:
            score += self._add_factor(factors, "missing_device_fingerprint", "No device fingerprint provided")

        ml_score = self._ml_anomaly_score(context)
        if ml_score > 0.5:
            ml_contribution = int(ml_score * 20)
            score += ml_contribution
            factors.append({"id": "ml_anomaly", "weight": ml_contribution, "reason": f"Behavioral anomaly detected (ml_score={ml_score:.2f})"})

        score = min(score, 100)
        tier = self._tier_for_score(score)

        logger.info("risk.assessed", score=score, tier=tier, user=context.auth.username, path=context.resource.path)
        return RiskAssessment(score=score, tier=tier, factors=factors, ml_score=ml_score)

    def _add_factor(self, factors: list, factor_id: str, reason: str) -> int:
        weight = self.RULE_WEIGHTS[factor_id]
        factors.append({"id": factor_id, "weight": weight, "reason": reason})
        return weight

    def _tier_for_score(self, score: int) -> str:
        if score <= settings.risk_threshold_low:
            return "LOW"
        if score <= settings.risk_threshold_medium:
            return "MEDIUM"
        if score <= settings.risk_threshold_high:
            return "HIGH"
        return "CRITICAL"

    def _ml_anomaly_score(self, context: ContextEnvelope) -> float:
        anomaly = 0.0
        if context.behavioral.get("off_hours_access") and context.behavioral.get("unknown_geo"):
            anomaly += 0.4
        if not context.auth.mfa_verified and context.resource.sensitivity == "RESTRICTED":
            anomaly += 0.3
        return min(anomaly, 1.0)