from typing import Dict, Any
from src.core.interfaces import BaseAnalyzer

class NetworkAnalyzer(BaseAnalyzer):
    """
    Classifies the client IP address (Private vs Public, Location).
    """
    
    async def analyze(self, request_context: Dict[str, Any]) -> Dict[str, Any]:
        ip = request_context.get("client_ip", "")
        
        result = {
            "ip": ip,
            "network_type": "PUBLIC",
            "country": "UNKNOWN",
            "score": 50.0
        }
        
        # Simple Private IP detection for MVP
        if ip.startswith("10.") or ip.startswith("192.168.") or ip.startswith("172.") or ip == "127.0.0.1":
            result["network_type"] = "PRIVATE"
            result["country"] = "LOCAL"
            result["score"] = 100.0 # High trust for internal networks
        else:
            result["network_type"] = "PUBLIC"
            result["country"] = "EXTERNAL"
            result["score"] = 40.0 # Lower trust for external networks
            
        return result
