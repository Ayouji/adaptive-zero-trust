from opensearchpy import AsyncOpenSearch
from src.core.config import settings
from src.core.logger import get_logger
import datetime
import asyncio

logger = get_logger("aztsl.opensearch")

class OpenSearchClient:
    def __init__(self):
        self.client = None
        self.index_name = settings.OPENSEARCH_INDEX
        self._initialized = False
        self._initializing = False
        self._lock = asyncio.Lock()

    def _create_client(self):
        auth = None
        if settings.OPENSEARCH_USERNAME and settings.OPENSEARCH_PASSWORD:
            auth = (settings.OPENSEARCH_USERNAME, settings.OPENSEARCH_PASSWORD)
            
        kwargs = {
            "hosts": [settings.OPENSEARCH_URL],
            "use_ssl": settings.OPENSEARCH_URL.startswith("https"),
            "verify_certs": False,
        }
        if auth:
            kwargs["http_auth"] = auth
            
        return AsyncOpenSearch(**kwargs)

    async def _init_index_with_retry(self):
        """Lazy initialization with exponential backoff retry."""
        if self._initialized:
            return True
            
        async with self._lock:
            # Double check inside lock
            if self._initialized:
                return True
                
            if self._initializing:
                return False
                
            self._initializing = True
            
            try:
                if not self.client:
                    self.client = self._create_client()
                
                # Try to connect and initialize
                max_attempts = 10
                for attempt in range(1, max_attempts + 1):
                    try:
                        exists = await self.client.indices.exists(index=self.index_name)
                        if not exists:
                            mapping = {
                                "mappings": {
                                    "properties": {
                                        "trace_id": {"type": "keyword"},
                                        "timestamp": {"type": "date"},
                                        "user_id": {"type": "keyword"},
                                        "username": {"type": "keyword"},
                                        "roles": {"type": "keyword"},
                                        "decision": {"type": "keyword"},
                                        "policy": {"type": "keyword"},
                                        "resource": {"type": "keyword"},
                                        "method": {"type": "keyword"},
                                        "client_ip": {"type": "ip"},
                                        "trust_score": {"type": "float"},
                                        "risk_score": {"type": "float"},
                                        "confidence_score": {"type": "float"},
                                        "latency_ms": {"type": "float"},
                                        "raw_context": {"type": "object"}
                                    }
                                }
                            }
                            await self.client.indices.create(index=self.index_name, body=mapping)
                            logger.info("opensearch_index_created", index=self.index_name, message="Index created")
                        else:
                            logger.info("opensearch_index_exists", index=self.index_name, message="Index already exists")
                        
                        logger.info("opensearch_connected", message="OpenSearch connected")
                        self._initialized = True
                        return True
                    except Exception as e:
                        if attempt == max_attempts:
                            logger.error("opensearch_init_failed", error=str(e), message="Max retries reached")
                            break
                        
                        wait_time = 2 ** attempt
                        logger.warning("opensearch_unavailable", attempt=attempt, wait_seconds=wait_time, message="OpenSearch unavailable, retrying...")
                        await asyncio.sleep(wait_time)
            finally:
                self._initializing = False
                
        return False

    async def index_decision(self, log_data: dict):
        """
        Asynchronously send the audit log to OpenSearch.
        Failures are caught and logged without raising exceptions.
        """
        # Lazy initialization
        if not self._initialized:
            # We don't await here directly if we want to not block? 
            # The prompt says "If initialization fails: retry automatically."
            # We will try to initialize inline. Since this is spawned via create_task, it won't block the HTTP response!
            success = await self._init_index_with_retry()
            if not success:
                logger.error("opensearch_index_error", trace_id=log_data.get("trace_id"), message="Cannot index because OpenSearch is not initialized")
                return
                
        try:
            document = {
                "trace_id": log_data.get("trace_id"),
                "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
                "user_id": log_data.get("identity", {}).get("user_id"),
                "username": log_data.get("identity", {}).get("username", "guest"),
                "roles": log_data.get("identity", {}).get("roles", []),
                "decision": log_data.get("decision"),
                "policy": log_data.get("applied_policy"),
                "resource": log_data.get("request_context", {}).get("uri"),
                "method": log_data.get("request_context", {}).get("method"),
                "client_ip": log_data.get("request_context", {}).get("client_ip"),
                "trust_score": log_data.get("trust_score"),
                "risk_score": log_data.get("risk_score"),
                "confidence_score": log_data.get("confidence_score"),
                "latency_ms": log_data.get("latency_ms"),
                "raw_context": log_data.get("raw_context")
            }
            
            await self.client.index(index=self.index_name, body=document)
            logger.info(
                "opensearch_indexed", 
                trace_id=document["trace_id"], 
                decision=document["decision"], 
                username=document["username"], 
                latency=document["latency_ms"], 
                index_name=self.index_name,
                message="Audit indexed successfully"
            )
        except Exception as e:
            # If connection is lost, reset initialized flag so it can retry next time
            self._initialized = False
            logger.error("opensearch_index_error", error=str(e), trace_id=log_data.get("trace_id"), message="Failed to index audit log")

# Global singleton instance
opensearch_client = OpenSearchClient()
