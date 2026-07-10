import pytest
from src.calculators.trust_calculator import TrustCalculator

def test_trust_calculator_weights():
    calc = TrustCalculator()
    results = {
        "identity": {"score": 100},
        "network": {"score": 50},
        "resource": {"score": 50}
    }
    # Using V1 static weights: Id=0.5, Net=0.2, Res=0.3
    # 100*0.5 + 50*0.2 + 50*0.3 = 50 + 10 + 15 = 75
    score = calc.compute(results)
    assert score == 75.0
