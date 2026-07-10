import structlog
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.db import Alert
from app.models.schemas import ContextEnvelope, RiskAssessment

logger = structlog.get_logger("aztsl.alerts")

class AlertEngine:
    async def evaluate_and_alert(self, db: AsyncSession, context: ContextEnvelope, risk: RiskAssessment):
        alerts = []
        user_id = context.auth.user_id or "unknown"
        
        # Risk Score > 80
        if risk.score > 80:
            alerts.append({
                "type": "HIGH_RISK_SCORE",
                "severity": "CRITICAL",
                "details": {"score": risk.score, "factors": risk.factors}
            })
            
        # Unknown Device
        if not context.device.fingerprint:
            alerts.append({
                "type": "UNKNOWN_DEVICE",
                "severity": "HIGH",
                "details": {"user_agent": context.device.user_agent}
            })
            
        # Impossible Travel
        if context.behavioral.get("ip_changed") and risk.geo_score < 100:
            alerts.append({
                "type": "IMPOSSIBLE_TRAVEL",
                "severity": "HIGH",
                "details": {"ip": context.network.source_ip, "country": context.network.geo_country}
            })
            
        # Too many failed logins
        if context.behavioral.get("too_many_failed_logins"):
            alerts.append({
                "type": "TOO_MANY_FAILED_LOGINS",
                "severity": "HIGH",
                "details": {}
            })
            
        # TOR detected
        if context.network.is_tor:
            alerts.append({
                "type": "TOR_NETWORK_DETECTED",
                "severity": "CRITICAL",
                "details": {"ip": context.network.source_ip}
            })

        for alert_data in alerts:
            alert = Alert(
                user_id=user_id,
                type=alert_data["type"],
                severity=alert_data["severity"],
                details=alert_data["details"]
            )
            db.add(alert)
            logger.warning("security.alert", type=alert.type, severity=alert.severity, user_id=user_id)

        if alerts:
            await db.commit()
