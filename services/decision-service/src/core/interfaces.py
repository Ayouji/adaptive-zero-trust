from abc import ABC, abstractmethod
from typing import Any, Dict

class BaseAnalyzer(ABC):
    """
    Interface for all Analyzers in the Adaptive Trust Engine.
    Enforces the Strategy Pattern.
    """
    
    @abstractmethod
    async def analyze(self, request_context: Dict[str, Any]) -> Dict[str, Any]:
        """
        Takes the incoming request context and returns an analysis dictionary.
        """
        pass
