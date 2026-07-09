import asyncio
from typing import Dict, Any
from src.analyzers.identity_analyzer import IdentityAnalyzer
from src.analyzers.network_analyzer import NetworkAnalyzer
from src.analyzers.resource_analyzer import ResourceAnalyzer
from src.calculators.trust_calculator import TrustCalculator
from src.models.trust_context import TrustContext

class PipelineOrchestrator:
    """
    Orchestrates the entire execution flow:
    Extract -> Parallel Analyze -> Calculate -> Build Context
    """
    
    def __init__(self):
        # V1 MVP hardcoded analyzers for Dependency Injection simulation
        self.analyzers = {
            "identity": IdentityAnalyzer(),
            "network": NetworkAnalyzer(),
            "resource": ResourceAnalyzer()
        }
        self.calculator = TrustCalculator()
        
    async def execute(self, request_context: Dict[str, Any]) -> TrustContext:
        """
        Executes all analyzers concurrently and builds the Trust Context.
        """
        # Run analyzers in parallel
        tasks = [analyzer.analyze(request_context) for analyzer in self.analyzers.values()]
        results = await asyncio.gather(*tasks)
        
        # Map results back to analyzer names
        analyzer_results = {name: result for name, result in zip(self.analyzers.keys(), results)}
        
        # Calculate Trust Score
        trust_score = self.calculator.calculate(analyzer_results)
        
        # Build Trust Context
        context = TrustContext(
            identity=analyzer_results["identity"],
            network=analyzer_results["network"],
            resource=analyzer_results["resource"],
            trust_score=trust_score
        )
        
        return context
