from typing import Dict, Any
from src.core.interfaces import BaseAnalyzer

class ResourceAnalyzer(BaseAnalyzer):
    """
    Classifies the requested endpoint sensitivity.
    """
    
    async def analyze(self, request_context: Dict[str, Any]) -> Dict[str, Any]:
        uri = request_context.get("uri", "/")
        
        result = {
            "uri": uri,
            "classification": "PUBLIC",
            "score": 100.0 # Base score represents how "safe" it is to access
        }
        
        if uri.startswith("/admin"):
            result["classification"] = "CRITICAL"
            result["score"] = 20.0 # Requires high overall trust to access
        elif uri.startswith("/hr"):
            result["classification"] = "CONFIDENTIAL"
            result["score"] = 50.0
        elif uri.startswith("/internal"):
            result["classification"] = "INTERNAL"
            result["score"] = 80.0
            
        return result
