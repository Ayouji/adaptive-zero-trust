from sqlalchemy.orm import declarative_base, Mapped, mapped_column, relationship
from sqlalchemy import Integer, String, Float, DateTime, JSON, Boolean, ForeignKey, Text
import datetime

Base = declarative_base()

class DeviceFingerprint(Base):
    __tablename__ = "device_fingerprints"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=True)
    fingerprint_hash: Mapped[str] = mapped_column(String, unique=True, index=True, nullable=False)
    os: Mapped[str] = mapped_column(String, nullable=True)
    browser: Mapped[str] = mapped_column(String, nullable=True)
    first_seen: Mapped[datetime.datetime] = mapped_column(DateTime, default=datetime.datetime.utcnow)
    last_seen: Mapped[datetime.datetime] = mapped_column(DateTime, default=datetime.datetime.utcnow)
    is_trusted: Mapped[bool] = mapped_column(Boolean, default=False)
    is_managed: Mapped[bool] = mapped_column(Boolean, default=False)


class UserBehaviorProfile(Base):
    __tablename__ = "user_behavior_profiles"

    user_id: Mapped[str] = mapped_column(String, primary_key=True, index=True)
    usual_login_hours: Mapped[dict] = mapped_column(JSON, default=dict)
    failed_login_count: Mapped[int] = mapped_column(Integer, default=0)
    last_login_ip: Mapped[str] = mapped_column(String, nullable=True)
    last_login_time: Mapped[datetime.datetime] = mapped_column(DateTime, nullable=True)


class Alert(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=True)
    type: Mapped[str] = mapped_column(String, nullable=False)
    severity: Mapped[str] = mapped_column(String, nullable=False)
    timestamp: Mapped[datetime.datetime] = mapped_column(DateTime, default=datetime.datetime.utcnow)
    details: Mapped[dict] = mapped_column(JSON, nullable=True)


class AuditLog(Base):
    __tablename__ = "audit_logs"
    
    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    trace_id: Mapped[str] = mapped_column(String, index=True, nullable=False)
    timestamp: Mapped[datetime.datetime] = mapped_column(DateTime, default=datetime.datetime.utcnow)
    user_id: Mapped[str] = mapped_column(String, index=True, nullable=True)
    username: Mapped[str] = mapped_column(String, nullable=True)
    resource_uri: Mapped[str] = mapped_column(String, nullable=False)
    method: Mapped[str] = mapped_column(String, nullable=False)
    client_ip: Mapped[str] = mapped_column(String, nullable=False)
    
    trust_score: Mapped[float] = mapped_column(Float, nullable=False)
    risk_score: Mapped[float] = mapped_column(Float, nullable=False)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False)
    
    # MVP 2 new scores
    device_score: Mapped[float] = mapped_column(Float, nullable=True)
    behavior_score: Mapped[float] = mapped_column(Float, nullable=True)
    historical_score: Mapped[float] = mapped_column(Float, nullable=True)
    
    # Geolocation MVP 2
    country: Mapped[str] = mapped_column(String, nullable=True)
    city: Mapped[str] = mapped_column(String, nullable=True)
    
    device_fingerprint_id: Mapped[int] = mapped_column(Integer, ForeignKey("device_fingerprints.id"), nullable=True)
    
    decision: Mapped[str] = mapped_column(String, nullable=False)
    applied_policy: Mapped[str] = mapped_column(String, nullable=True)
    latency_ms: Mapped[float] = mapped_column(Float, nullable=False)
    raw_context: Mapped[dict] = mapped_column(JSON, nullable=True)
    
    # MVP 2 explainability
    explainability: Mapped[dict] = mapped_column(JSON, nullable=True)
