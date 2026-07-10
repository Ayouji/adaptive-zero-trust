from datetime import datetime, timezone
import structlog
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from app.models.db import UserBehaviorProfile

logger = structlog.get_logger("aztsl.behavior")

class BehaviorEngine:
    async def analyze(self, db: AsyncSession, user_id: str | None, current_ip: str, auth_success: bool) -> dict:
        hints = {}
        if not user_id:
            return hints
            
        stmt = select(UserBehaviorProfile).where(UserBehaviorProfile.user_id == user_id)
        result = await db.execute(stmt)
        profile = result.scalars().first()

        now = datetime.utcnow()
        
        if not profile:
            profile = UserBehaviorProfile(
                user_id=user_id,
                usual_login_hours={},
                failed_login_count=0,
                last_login_ip=current_ip,
                last_login_time=now
            )
            db.add(profile)
            hints["new_user_profile"] = True
        else:
            # Check impossible travel / IP change
            if profile.last_login_ip and profile.last_login_ip != current_ip:
                hints["ip_changed"] = True
            
            # Update failed logins
            if not auth_success:
                profile.failed_login_count += 1
                if profile.failed_login_count > 5:
                    hints["too_many_failed_logins"] = True
            else:
                profile.failed_login_count = 0
                profile.last_login_ip = current_ip
                profile.last_login_time = now
                
                # Update usual login hours distribution
                hour_str = str(now.hour)
                hours = profile.usual_login_hours.copy()
                hours[hour_str] = hours.get(hour_str, 0) + 1
                profile.usual_login_hours = hours

        await db.commit()
        return hints
