from typing import Dict, Any

class TrustCalculator:
    """
    Calculates the final Trust Score based on statically weighted analyzer scores.
    """
    
    # Version 1 weights (Static)
    WEIGHTS = {
        "identity": 0.50,
        "network": 0.20,
        "resource": 0.30
    }
    
    def calculate(self, analyzer_results: Dict[str, Dict[str, Any]]) -> float:
        """
        Computes the final trust score (0-100).
        """
        identity_score = analyzer_results.get("identity", {}).get("score", 0.0)
        network_score = analyzer_results.get("network", {}).get("score", 0.0)
        resource_score = analyzer_results.get("resource", {}).get("score", 0.0)
        
        final_score = (
            (identity_score * self.WEIGHTS["identity"]) +
            (network_score * self.WEIGHTS["network"]) +
            (resource_score * self.WEIGHTS["resource"])
        )
        
        return round(final_score, 2)
