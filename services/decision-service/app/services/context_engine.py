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


class ContextEngine:
    def build(
        self,
        auth: AuthContext,
        source_ip: str,
        user_agent: str | None,
        path: str,
        method: str,
        host: str | None = None,
        device_fingerprint: str | None = None,
    ) -> ContextEnvelope:
        now = datetime.now(timezone.utc)
        device = self._parse_device(user_agent, device_fingerprint)
        network = self._parse_network(source_ip)
        temporal = self._parse_temporal(now)
        resource = self._parse_resource(path, method, host)

        return ContextEnvelope(
            auth=auth,
            device=device,
            network=network,
            temporal=temporal,
            resource=resource,
            behavioral=self._behavioral_hints(auth, network, temporal),
        )

    def _parse_device(self, user_agent: str | None, fingerprint: str | None) -> DeviceContext:
        ua = user_agent or ""
        os_name = "unknown"
        browser = "unknown"

        if "Windows" in ua:
            os_name = "Windows"
        elif "Mac OS" in ua or "Macintosh" in ua:
            os_name = "macOS"
        elif "Linux" in ua:
            os_name = "Linux"
        elif "Android" in ua:
            os_name = "Android"
        elif "iPhone" in ua or "iPad" in ua:
            os_name = "iOS"

        if "Chrome" in ua and "Edg" not in ua:
            browser = "Chrome"
        elif "Firefox" in ua:
            browser = "Firefox"
        elif "Safari" in ua and "Chrome" not in ua:
            browser = "Safari"
        elif "Edg" in ua:
            browser = "Edge"

        return DeviceContext(
            user_agent=user_agent,
            fingerprint=fingerprint,
            compliant=bool(user_agent),
            os=os_name,
            browser=browser,
        )

    def _parse_network(self, source_ip: str) -> NetworkContext:
        is_private = any(pattern.match(source_ip) for pattern in PRIVATE_IP_RANGES)
        return NetworkContext(
            source_ip=source_ip,
            geo_country="LOCAL" if is_private else "UNKNOWN",
            geo_city="LOCAL" if is_private else None,
            is_vpn=False,
            is_tor=False,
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