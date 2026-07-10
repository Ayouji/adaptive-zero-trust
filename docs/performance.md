# Performance Testing

To validate the scalability of the Adaptive Trust Engine, we use `locust`.

## Running the Performance Test

```bash
pip install locust
locust -f tests/performance/locustfile.py --headless -u 100 -r 10 --run-time 1m
```

## Objectives
- Sub-50ms latency for policy evaluation.
- High throughput concurrent request handling thanks to FastAPI `asyncio`.
