import httpx
import logging
from typing import Dict, Any
from src.core.config import settings
from src.models.trust_context import TrustContext

logger = logging.getLogger(__name__)

class OPAPolicyService:
    """
    Policy Evaluation Service (OPA Connector).
    Sends the Trust Context to OPA and returns the decision.
    """
    
    async def evaluate(self, trust_context: TrustContext) -> Dict[str, Any]:
        """
        Calls OPA and returns the evaluation response.
        """
        payload = {
            "input": trust_context.model_dump()
        }
        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(settings.OPA_URL, json=payload, timeout=2.0)
                response.raise_for_status()
                
                result = response.json().get("result", {})
                
                # If OPA returns empty or undefined, default to deny
                if not result:
                    return {"allow": False, "deny": True, "step_up_mfa": False}
                    
                return result
                
        except Exception as e:
            logger.error(f"Failed to communicate with OPA: {e}")
            return {"allow": False, "deny": True, "step_up_mfa": False, "error": str(e)}
