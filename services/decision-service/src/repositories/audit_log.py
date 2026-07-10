from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import declarative_base
from sqlalchemy import Column, Integer, String, Float, DateTime, JSON, Boolean
import datetime
from src.core.config import settings

Base = declarative_base()

class AuditLog(Base):
    __tablename__ = "audit_logs"
    
    id = Column(Integer, primary_key=True, index=True)
    trace_id = Column(String, index=True, nullable=False)
    timestamp = Column(DateTime, default=datetime.datetime.utcnow)
    user_id = Column(String, index=True, nullable=True)
    username = Column(String, nullable=True)
    resource_uri = Column(String, nullable=False)
    method = Column(String, nullable=False)
    client_ip = Column(String, nullable=False)
    trust_score = Column(Float, nullable=False)
    risk_score = Column(Float, nullable=False)
    confidence_score = Column(Float, nullable=False)
    decision = Column(String, nullable=False)
    applied_policy = Column(String, nullable=True)
    latency_ms = Column(Float, nullable=False)
    raw_context = Column(JSON, nullable=True)

engine = create_async_engine(settings.DATABASE_URL, echo=False)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)

class AuditLogRepository:
    @classmethod
    async def init_db(cls):
        async with engine.begin() as conn:
            await conn.run_sync(Base.metadata.create_all)

    @classmethod
    async def create_log(cls, trace_id: str, identity: dict, request_context: dict, trust_score: float, risk_score: float, confidence_score: float, decision: str, applied_policy: str, latency_ms: float, raw_context: dict):
        async with AsyncSessionLocal() as session:
            log_entry = AuditLog(
                trace_id=trace_id,
                user_id=identity.get("user_id"),
                username=identity.get("username", "guest"),
                resource_uri=request_context.get("uri"),
                method=request_context.get("method"),
                client_ip=request_context.get("client_ip"),
                trust_score=trust_score,
                risk_score=risk_score,
                confidence_score=confidence_score,
                decision=decision,
                applied_policy=applied_policy,
                latency_ms=latency_ms,
                raw_context=raw_context
            )
            session.add(log_entry)
            await session.commit()
