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
        Maps the new TrustContext to the old OPA schema.
        """
        # Map V1 MVP TrustContext to Legacy OPA Schema
        payload = {
            "input": {
                "auth": {
                    "authenticated": trust_context.identity.get("authenticated", False),
                    "roles": [trust_context.identity.get("role", "guest")],
                    "mfa_verified": trust_context.identity.get("mfa", False)
                },
                "resource": {
                    "path": trust_context.resource.get("uri", "/"),
                    "method": "GET", # Default for now or passed from upstream
                    "sensitivity": trust_context.resource.get("classification", "PUBLIC")
                },
                "risk": {
                    # OPA expects a 'risk score' (0-100, where 100 is bad). 
                    # Our Trust Score is 0-100 where 100 is good.
                    # So Risk = 100 - Trust Score
                    "score": 100 - trust_context.trust_score
                }
            }
        }

        
        try:
            async with httpx.AsyncClient() as client:
                response = await client.post(settings.opa_decision_url, json=payload, timeout=2.0)
                response.raise_for_status()
                
                result = response.json().get("result", {})
                
                # If OPA returns empty or undefined, default to deny
                if not result:
                    return {"allow": False, "deny": True, "step_up_mfa": False}
                    
                return result
                
        except Exception as e:
            logger.error(f"Failed to communicate with OPA: {e}")
            return {"allow": False, "deny": True, "step_up_mfa": False, "error": str(e)}
