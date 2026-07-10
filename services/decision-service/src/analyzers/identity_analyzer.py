import json
import base64
from typing import Dict, Any
from src.core.interfaces import BaseAnalyzer

class IdentityAnalyzer(BaseAnalyzer):
    """
    Validates JWT and extracts identity context: role, authenticated status, MFA.
    """
    
    async def analyze(self, request_context: Dict[str, Any]) -> Dict[str, Any]:
        auth_header = request_context.get("auth_header")
        result = {
            "authenticated": False,
            "user_id": None,
            "username": "guest",
            "email": None,
            "role": "guest",
            "roles": [],
            "mfa": False,
            "score": 0.0 # Base score for identity
        }
        
        if not auth_header or not auth_header.startswith("Bearer "):
            return result
            
        token = auth_header.split(" ")[1]
        try:
            # For V1 MVP, we do a simple decode without signature verification
            # In a real setup, Keycloak keys would be fetched and verified
            parts = token.split(".")
            if len(parts) == 3:
                payload_b64 = parts[1]
                payload_b64 += "=" * ((4 - len(payload_b64) % 4) % 4)
                payload = json.loads(base64.urlsafe_b64decode(payload_b64).decode("utf-8"))
                result["authenticated"] = True
                
                # Extract detailed identity
                result["user_id"] = payload.get("sub")
                result["username"] = payload.get("preferred_username", "unknown")
                result["email"] = payload.get("email")
                
                # Extract role (Realm roles in Keycloak)
                realm_access = payload.get("realm_access", {})
                roles = realm_access.get("roles", [])
                result["roles"] = roles
                
                if "admin" in roles:
                    result["role"] = "admin"
                elif "employee" in roles:
                    result["role"] = "employee"
                elif "contractor" in roles:
                    result["role"] = "contractor"
                    
                # Extract MFA info (ACR claim)
                acr = payload.get("acr", "")
                if acr == "1" or "mfa" in acr.lower():
                    result["mfa"] = True
                    
                # Assign base score based on role
                if result["role"] == "admin":
                    result["score"] = 100.0
                elif result["role"] == "employee":
                    result["score"] = 80.0
                elif result["role"] == "contractor":
                    result["score"] = 50.0
                else:
                    result["score"] = 10.0
                    
        except Exception:
            pass # Invalid token
            
        return result
