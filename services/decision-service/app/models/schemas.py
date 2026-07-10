from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class DecisionAction(str, Enum):
    ALLOW = "ALLOW"
    DENY = "DENY"
    REQUIRE_MFA = "REQUIRE_MFA"
    READ_ONLY = "READ_ONLY"
    ALLOW_WITH_MONITORING = "ALLOW_WITH_MONITORING"


class AuthContext(BaseModel):
    authenticated: bool = False
    user_id: str | None = None
    username: str | None = None
    email: str | None = None
    roles: list[str] = Field(default_factory=list)
    mfa_verified: bool = False
    step_up_completed: bool = False
    acr: str | None = None
    token_jti: str | None = None


class DeviceContext(BaseModel):
    user_agent: str | None = None
    fingerprint: str | None = None
    compliant: bool = True
    os: str | None = None
    browser: str | None = None


class NetworkContext(BaseModel):
    source_ip: str
    geo_country: str | None = None
    geo_city: str | None = None
    is_vpn: bool = False
    is_tor: bool = False
    asn: str | None = None


class TemporalContext(BaseModel):
    timestamp: str
    is_business_hours: bool = True
    day_of_week: int = 0


class ResourceContext(BaseModel):
    path: str
    method: str
    host: str | None = None
    sensitivity: str = "INTERNAL"


class ContextEnvelope(BaseModel):
    auth: AuthContext
    device: DeviceContext
    network: NetworkContext
    temporal: TemporalContext
    resource: ResourceContext
    behavioral: dict[str, Any] = Field(default_factory=dict)


class RiskAssessment(BaseModel):
    score: int = Field(ge=0, le=100) # Overall Risk Score
    trust_score: int = Field(ge=0, le=100, default=0)
    confidence_score: int = Field(ge=0, le=100, default=100)
    device_score: int = Field(ge=0, le=100, default=0)
    behavior_score: int = Field(ge=0, le=100, default=0)
    geo_score: int = Field(ge=0, le=100, default=0)
    historical_score: int = Field(ge=0, le=100, default=0)
    tier: str
    factors: list[dict[str, Any]] = Field(default_factory=list)
    ml_score: float | None = None


class PolicyResult(BaseModel):
    allow: bool = False
    require_mfa: bool = False
    read_only: bool = False
    allow_with_monitoring: bool = False
    deny: bool = False
    matched_policies: list[str] = Field(default_factory=list)
    obligations: list[str] = Field(default_factory=list)


class AccessDecision(BaseModel):
    decision: DecisionAction
    risk_score: int
    risk_tier: str
    policy_id: str | None = None
    obligations: list[str] = Field(default_factory=list)
    ttl_seconds: int = 300
    trace_id: str
    reason: str | None = None
    context: ContextEnvelope | None = None
    explainability: dict[str, Any] | None = None


class EvaluateRequest(BaseModel):
    authorization: str | None = None
    source_ip: str = "0.0.0.0"
    user_agent: str | None = None
    path: str = "/"
    method: str = "GET"
    host: str | None = None
    device_fingerprint: str | None = None