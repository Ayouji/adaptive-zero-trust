from opensearchpy import AsyncOpenSearch
from src.core.config import settings
from src.core.logger import get_logger
import datetime

logger = get_logger("aztsl.opensearch")

class OpenSearchClient:
    def __init__(self):
        auth = None
        if settings.OPENSEARCH_USERNAME and settings.OPENSEARCH_PASSWORD:
            auth = (settings.OPENSEARCH_USERNAME, settings.OPENSEARCH_PASSWORD)
            
        # Initialize async OpenSearch client
        kwargs = {
            "hosts": [settings.OPENSEARCH_URL],
            "use_ssl": settings.OPENSEARCH_URL.startswith("https"),
            "verify_certs": False,
        }
        if auth:
            kwargs["http_auth"] = auth
            
        self.client = AsyncOpenSearch(**kwargs)
        self.index_name = settings.OPENSEARCH_INDEX

    async def init_index(self):
        """Create the index with mapping if it does not exist."""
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
                logger.info("opensearch_index_created", index=self.index_name)
        except Exception as e:
            logger.error("opensearch_init_error", error=str(e))

    async def index_decision(self, log_data: dict):
        """
        Asynchronously send the audit log to OpenSearch.
        Failures are caught and logged without raising exceptions.
        """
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
                index_name=self.index_name
            )
        except Exception as e:
            logger.error("opensearch_index_error", error=str(e), trace_id=log_data.get("trace_id"))

# Global singleton instance
opensearch_client = OpenSearchClient()
