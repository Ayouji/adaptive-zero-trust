from prometheus_client import Counter, Histogram, Gauge

# Request Counters
REQUESTS_TOTAL = Counter(
    "aztsl_requests_total", 
    "Total number of authorization requests processed",
    ["decision", "resource"]
)

# Latency Histograms
DECISION_LATENCY = Histogram(
    "aztsl_decision_latency_seconds", 
    "Latency of the entire authorization pipeline in seconds"
)
OPA_LATENCY = Histogram(
    "aztsl_opa_latency_seconds", 
    "Latency of the OPA policy evaluation in seconds"
)

# Score Gauges
TRUST_SCORE_GAUGE = Gauge(
    "aztsl_trust_score",
    "Calculated Trust Score of the last evaluated request"
)
RISK_SCORE_GAUGE = Gauge(
    "aztsl_risk_score",
    "Calculated Risk Score of the last evaluated request"
)
CONFIDENCE_SCORE_GAUGE = Gauge(
    "aztsl_confidence_score",
    "Calculated Confidence Score of the last evaluated request"
)
