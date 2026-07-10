import re
from datetime import datetime, timezone

import structlog

from app.models.schemas import (
    AuthContext,
    ContextEnvelope,
    DeviceContext,
    NetworkContext,
    ResourceContext,
    TemporalContext,
)

logger = structlog.get_logger()

PRIVATE_IP_RANGES = (
    re.compile(r"^10\."),
    re.compile(r"^172\.(1[6-9]|2\d|3[01])\."),
    re.compile(r"^192\.168\."),
    re.compile(r"^127\."),
)


from sqlalchemy.ext.asyncio import AsyncSession
from app.services.device_engine import DeviceEngine
from app.services.behavior_engine import BehaviorEngine
from app.services.geo_engine import GeoEngine

class ContextEngine:
    def __init__(self):
        self.device_engine = DeviceEngine()
        self.behavior_engine = BehaviorEngine()
        self.geo_engine = GeoEngine()

    async def build(
        self,
        db: AsyncSession,
        auth: AuthContext,
        source_ip: str,
        user_agent: str | None,
        path: str,
        method: str,
        host: str | None = None,
        device_fingerprint: str | None = None,
    ) -> ContextEnvelope:
        now = datetime.now(timezone.utc)
        
        # Async tasks could be gathered here, but we'll await sequentially for clarity/DB session safety
        device = await self.device_engine.analyze(db, auth.user_id, user_agent, device_fingerprint)
        network = self._parse_network(source_ip)
        temporal = self._parse_temporal(now)
        resource = self._parse_resource(path, method, host)
        
        behavioral_hints = await self.behavior_engine.analyze(db, auth.user_id, source_ip, auth.authenticated)
        # add temporal hints
        if auth.username and network.geo_country == "UNKNOWN":
            behavioral_hints["unknown_geo"] = True
        if not temporal.is_business_hours:
            behavioral_hints["off_hours_access"] = True

        return ContextEnvelope(
            auth=auth,
            device=device,
            network=network,
            temporal=temporal,
            resource=resource,
            behavioral=behavioral_hints,
        )

    def _parse_network(self, source_ip: str) -> NetworkContext:
        geo = self.geo_engine.analyze(source_ip)
        return NetworkContext(
            source_ip=source_ip,
            geo_country=geo["country"],
            geo_city=geo["city"],
            asn=geo["asn"],
            is_vpn=geo["is_vpn"],
            is_tor=geo["is_tor"],
        )

    def _parse_temporal(self, now: datetime) -> TemporalContext:
        hour = now.hour
        weekday = now.weekday()
        is_business_hours = weekday < 5 and 8 <= hour < 18
        return TemporalContext(
            timestamp=now.isoformat(),
            is_business_hours=is_business_hours,
            day_of_week=weekday,
        )

    def _parse_resource(self, path: str, method: str, host: str | None) -> ResourceContext:
        sensitivity = "INTERNAL"
        if path.startswith("/admin"):
            sensitivity = "RESTRICTED"
        elif path.startswith("/hr"):
            sensitivity = "CONFIDENTIAL"

        return ResourceContext(
            path=path,
            method=method.upper(),
            host=host,
            sensitivity=sensitivity,
        )

    def _behavioral_hints(self, auth: AuthContext, network: NetworkContext, temporal: TemporalContext) -> dict:
        hints: dict = {}
        if auth.username and network.geo_country == "UNKNOWN":
            hints["unknown_geo"] = True
        if not temporal.is_business_hours:
            hints["off_hours_access"] = True
        return hints