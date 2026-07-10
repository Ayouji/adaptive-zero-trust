import hashlib
from datetime import datetime, timezone
import structlog
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.db import DeviceFingerprint
from app.models.schemas import DeviceContext

logger = structlog.get_logger("aztsl.device")

class DeviceEngine:
    def __init__(self):
        pass

    async def analyze(self, db: AsyncSession, user_id: str | None, user_agent: str | None, fingerprint_header: str | None) -> DeviceContext:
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

        # Generate unique hash if fingerprint_header is missing
        raw_fingerprint = fingerprint_header or f"{user_id or 'anon'}-{os_name}-{browser}-{ua}"
        fingerprint_hash = hashlib.sha256(raw_fingerprint.encode()).hexdigest()

        is_trusted = False
        is_managed = False

        if user_id:
            stmt = select(DeviceFingerprint).where(DeviceFingerprint.user_id == user_id, DeviceFingerprint.fingerprint_hash == fingerprint_hash)
            result = await db.execute(stmt)
            device_record = result.scalars().first()

            if device_record:
                device_record.last_seen = datetime.utcnow()
                is_trusted = device_record.is_trusted
                is_managed = device_record.is_managed
                await db.commit()
            else:
                # New device for user
                new_device = DeviceFingerprint(
                    user_id=user_id,
                    fingerprint_hash=fingerprint_hash,
                    os=os_name,
                    browser=browser,
                    is_trusted=False,
                    is_managed=False
                )
                db.add(new_device)
                await db.commit()

        return DeviceContext(
            user_agent=user_agent,
            fingerprint=fingerprint_hash,
            compliant=bool(user_agent),
            os=os_name,
            browser=browser
        )
