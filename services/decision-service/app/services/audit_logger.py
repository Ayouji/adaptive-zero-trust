import structlog
from sqlalchemy.ext.asyncio import AsyncSession
from app.models.db import AuditLog
from app.models.schemas import AccessDecision
from app.services.opensearch_client import opensearch_client
import asyncio
from datetime import datetime

logger = structlog.get_logger("aztsl.audit")

class AuditLogger:
    async def log_decision(self, db: AsyncSession, decision: AccessDecision):
        now = datetime.utcnow()
        # Ensure context exists
        if not decision.context:
            return
            
        c = decision.context
        
        # Postgres Log
        db_log = AuditLog(
            trace_id=decision.trace_id,
            timestamp=now,
            user_id=c.auth.user_id,
            username=c.auth.username,
            resource_uri=c.resource.path,
            method=c.resource.method,
            client_ip=c.network.source_ip,
            trust_score=decision.explainability.get("trust_components", {}).get("trust_score", 0) if decision.explainability else 0,
            risk_score=decision.risk_score,
            confidence_score=decision.explainability.get("trust_components", {}).get("confidence_score", 0) if decision.explainability else 0,
            device_score=decision.explainability.get("trust_components", {}).get("device_score", 0) if decision.explainability else 0,
            behavior_score=decision.explainability.get("trust_components", {}).get("behavior_score", 0) if decision.explainability else 0,
            historical_score=decision.explainability.get("trust_components", {}).get("historical_score", 0) if decision.explainability else 0,
            country=c.network.geo_country,
            city=c.network.geo_city,
            decision=decision.decision.value,
            applied_policy=decision.policy_id,
            latency_ms=0.0, # Handled in router usually
            explainability=decision.explainability
        )
        db.add(db_log)
        await db.commit()
        
        # OpenSearch Log
        os_log = {
            "trace_id": decision.trace_id,
            "timestamp": now.isoformat() + "Z",
            "user_id": c.auth.user_id,
            "username": c.auth.username,
            "resource_uri": c.resource.path,
            "method": c.resource.method,
            "client_ip": c.network.source_ip,
            "trust_score": db_log.trust_score,
            "risk_score": db_log.risk_score,
            "confidence_score": db_log.confidence_score,
            "device_score": db_log.device_score,
            "behavior_score": db_log.behavior_score,
            "historical_score": db_log.historical_score,
            "country": db_log.country,
            "city": db_log.city,
            "decision": decision.decision.value,
            "applied_policy": decision.policy_id,
            "explainability": decision.explainability
        }
        
        asyncio.create_task(opensearch_client.index_decision(os_log))
