from opensearchpy import AsyncOpenSearch
from app.config import settings
import structlog
import asyncio
from datetime import datetime

logger = structlog.get_logger("aztsl.opensearch")

class OpenSearchClient:
    def __init__(self):
        self.client = None
        self.decisions_index = "adaptive-trust-decisions"
        self.alerts_index = "adaptive-trust-alerts"
        self._initialized = False
        self._initializing = False
        self._lock = asyncio.Lock()

    def _create_client(self):
        auth = None
        # Use config if exists, else defaults
        url = getattr(settings, "opensearch_url", "http://opensearch:9200")
        
        kwargs = {
            "hosts": [url],
            "use_ssl": url.startswith("https"),
            "verify_certs": False,
        }
        return AsyncOpenSearch(**kwargs)

    async def _init_indexes_with_retry(self):
        if self._initialized:
            return True
            
        async with self._lock:
            if self._initialized: return True
            if self._initializing: return False
                
            self._initializing = True
            
            try:
                if not self.client:
                    self.client = self._create_client()
                
                max_attempts = 10
                for attempt in range(1, max_attempts + 1):
                    try:
                        # Decisions index
                        if not await self.client.indices.exists(index=self.decisions_index):
                            mapping_decisions = {
                                "mappings": {
                                    "properties": {
                                        "trace_id": {"type": "keyword"},
                                        "timestamp": {"type": "date"},
                                        "user_id": {"type": "keyword"},
                                        "username": {"type": "keyword"},
                                        "resource_uri": {"type": "keyword"},
                                        "method": {"type": "keyword"},
                                        "client_ip": {"type": "ip"},
                                        "trust_score": {"type": "float"},
                                        "risk_score": {"type": "float"},
                                        "confidence_score": {"type": "float"},
                                        "device_score": {"type": "float"},
                                        "behavior_score": {"type": "float"},
                                        "historical_score": {"type": "float"},
                                        "country": {"type": "keyword"},
                                        "city": {"type": "keyword"},
                                        "decision": {"type": "keyword"},
                                        "applied_policy": {"type": "keyword"},
                                        "latency_ms": {"type": "float"},
                                        "explainability": {"type": "object"}
                                    }
                                }
                            }
                            await self.client.indices.create(index=self.decisions_index, body=mapping_decisions)
                            
                        # Alerts index
                        if not await self.client.indices.exists(index=self.alerts_index):
                            mapping_alerts = {
                                "mappings": {
                                    "properties": {
                                        "user_id": {"type": "keyword"},
                                        "type": {"type": "keyword"},
                                        "severity": {"type": "keyword"},
                                        "timestamp": {"type": "date"},
                                        "details": {"type": "object"}
                                    }
                                }
                            }
                            await self.client.indices.create(index=self.alerts_index, body=mapping_alerts)
                        
                        logger.info("opensearch.connected", message="OpenSearch connected and indexes verified")
                        self._initialized = True
                        return True
                    except Exception as e:
                        if attempt == max_attempts:
                            logger.error("opensearch.init_failed", error=str(e))
                            break
                        wait_time = 2 ** attempt
                        await asyncio.sleep(wait_time)
            finally:
                self._initializing = False
        return False

    async def index_decision(self, log_data: dict):
        if not self._initialized:
            success = await self._init_indexes_with_retry()
            if not success:
                logger.error("opensearch.index_error", trace_id=log_data.get("trace_id"))
                return
                
        try:
            # Assure format
            if "timestamp" not in log_data or not isinstance(log_data["timestamp"], str):
                log_data["timestamp"] = datetime.utcnow().isoformat() + "Z"
            await self.client.index(index=self.decisions_index, body=log_data)
        except Exception as e:
            self._initialized = False
            logger.error("opensearch.index_error", error=str(e), trace_id=log_data.get("trace_id"))

    async def index_alert(self, alert_data: dict):
        if not self._initialized:
            success = await self._init_indexes_with_retry()
            if not success: return
        try:
            if "timestamp" not in alert_data or not isinstance(alert_data["timestamp"], str):
                alert_data["timestamp"] = datetime.utcnow().isoformat() + "Z"
            await self.client.index(index=self.alerts_index, body=alert_data)
        except Exception as e:
            self._initialized = False
            logger.error("opensearch.alert_index_error", error=str(e))

opensearch_client = OpenSearchClient()
