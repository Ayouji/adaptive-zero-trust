import structlog

from app.config import settings
from app.models.schemas import ContextEnvelope, RiskAssessment

logger = structlog.get_logger("aztsl.risk")


class RiskEngine:
    RULE_WEIGHTS = {
        "unauthenticated": 100,
        "no_mfa": 30,
        "off_hours": 15,
        "unknown_geo": 20,
        "contractor_restricted_resource": 25,
        "admin_path_non_admin": 40,
        "write_on_high_sensitivity": 20,
        "missing_device_fingerprint": 20,
        "tor_or_vpn": 50,
        "ip_changed": 30,
        "too_many_failed_logins": 50,
    }

    def assess(self, context: ContextEnvelope) -> RiskAssessment:
        factors: list[dict] = []
        risk_score = 0
        trust_score = 100
        confidence_score = 100

        # Base Identity & Auth
        if not context.auth.authenticated:
            risk_score += self._add_factor(factors, "unauthenticated", "No valid authentication")
            trust_score -= 80
        if context.auth.authenticated and not context.auth.mfa_verified:
            risk_score += self._add_factor(factors, "no_mfa", "MFA not verified in token")
            trust_score -= 20

        # Temporal / Behavioral
        if not context.temporal.is_business_hours:
            risk_score += self._add_factor(factors, "off_hours", "Access outside business hours")
        if context.behavioral.get("unknown_geo"):
            risk_score += self._add_factor(factors, "unknown_geo", "Source from unknown geography")

        # Network & Geo
        geo_score = 100
        if context.network.is_vpn or context.network.is_tor:
            risk_score += self._add_factor(factors, "tor_or_vpn", "VPN or Tor detected")
            geo_score -= 50
        if context.network.geo_country == "UNKNOWN":
            geo_score -= 20
        elif context.network.geo_country != "LOCAL":
            # For demonstration, slightly reduce trust for non-local public IP
            geo_score -= 10

        # Resources
        if "contractor" in context.auth.roles and context.resource.sensitivity in ("RESTRICTED", "CONFIDENTIAL"):
            risk_score += self._add_factor(factors, "contractor_restricted_resource", "Contractor accessing sensitive resource")
        if context.resource.path.startswith("/admin") and "admin" not in context.auth.roles:
            risk_score += self._add_factor(factors, "admin_path_non_admin", "Non-admin accessing admin path")
        if context.resource.method in ("POST", "PUT", "PATCH", "DELETE") and context.resource.sensitivity in ("CONFIDENTIAL", "RESTRICTED"):
            risk_score += self._add_factor(factors, "write_on_high_sensitivity", "Write operation on sensitive resource")

        # Device Score
        device_score = 100
        if not context.device.fingerprint:
            risk_score += self._add_factor(factors, "missing_device_fingerprint", "No device fingerprint provided")
            device_score = 0
            confidence_score -= 40
        else:
            if not context.device.compliant:
                device_score -= 30
            # If we had is_trusted from DB here, we'd add it, but currently DeviceContext doesn't expose it. Let's assume standard device score.
            
        # Behavior / Historical Score
        behavior_score = 100
        historical_score = 100
        if context.behavioral.get("ip_changed"):
            risk_score += self._add_factor(factors, "ip_changed", "Impossible travel or IP change")
            behavior_score -= 40
        if context.behavioral.get("too_many_failed_logins"):
            risk_score += self._add_factor(factors, "too_many_failed_logins", "Too many recent failed logins")
            historical_score -= 60
        if context.behavioral.get("new_user_profile"):
            # Unknown historical profile
            confidence_score -= 20
            historical_score = 50

        # ML Anomaly
        ml_score = self._ml_anomaly_score(context)
        if ml_score > 0.5:
            ml_contribution = int(ml_score * 20)
            risk_score += ml_contribution
            trust_score -= ml_contribution
            factors.append({"id": "ml_anomaly", "weight": ml_contribution, "reason": f"Behavioral anomaly detected (ml_score={ml_score:.2f})"})

        # Final score bounding
        risk_score = max(0, min(risk_score, 100))
        trust_score = max(0, min(trust_score - (risk_score // 2), 100))
        confidence_score = max(0, min(confidence_score, 100))
        
        device_score = max(0, min(device_score, 100))
        behavior_score = max(0, min(behavior_score, 100))
        geo_score = max(0, min(geo_score, 100))
        historical_score = max(0, min(historical_score, 100))

        tier = self._tier_for_score(risk_score)

        logger.info("risk.assessed", risk=risk_score, trust=trust_score, conf=confidence_score, tier=tier, user=context.auth.username)
        return RiskAssessment(
            score=risk_score, 
            trust_score=trust_score,
            confidence_score=confidence_score,
            device_score=device_score,
            behavior_score=behavior_score,
            geo_score=geo_score,
            historical_score=historical_score,
            tier=tier, 
            factors=factors, 
            ml_score=ml_score
        )

    def _add_factor(self, factors: list, factor_id: str, reason: str) -> int:
        weight = self.RULE_WEIGHTS.get(factor_id, 10)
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