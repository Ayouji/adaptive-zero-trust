from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from contextlib import asynccontextmanager
from src.api.router import router
from src.core.logger import setup_logger, get_logger
from src.repositories.audit_log import AuditLogRepository
from src.connectors.opensearch_client import opensearch_client

# Initialize structured logging
setup_logger()
logger = get_logger("aztsl.main")

@asynccontextmanager
async def lifespan(app: FastAPI):
    # Startup
    logger.info("application_startup", message="Initializing Database and OpenSearch...")
    await AuditLogRepository.init_db()
    await opensearch_client.init_index()
    yield
    # Shutdown
    logger.info("application_shutdown", message="Shutting down...")

app = FastAPI(
    title="Adaptive Trust Engine (V1 MVP)",
    description="Dynamic Zero Trust Access Control Engine",
    version="1.0.0",
    lifespan=lifespan
)

# Global Exception Handlers for consistent error responses
@app.exception_handler(Exception)
async def global_exception_handler(request: Request, exc: Exception):
    logger.error("unhandled_exception", error=str(exc), path=request.url.path)
    return JSONResponse(
        status_code=500,
        content={"error": "Internal Server Error", "code": "ZT-500", "message": "An unexpected error occurred."}
    )

from prometheus_client import make_asgi_app
app.mount("/metrics", make_asgi_app())

# Include the main router without prefix so Nginx auth_request hits /auth/verify
app.include_router(router)

@app.get("/health")
async def health():
    import httpx
    from src.core.config import settings
    from src.repositories.audit_log import engine
    from sqlalchemy import text
    
    dependencies = {
        "postgres": "DOWN",
        "opa": "DOWN"
    }
    
    # Check Postgres
    try:
        async with engine.connect() as conn:
            await conn.execute(text("SELECT 1"))
        dependencies["postgres"] = "UP"
    except Exception:
        pass
        
    # Check OPA
    try:
        async with httpx.AsyncClient() as client:
            resp = await client.get(f"{settings.OPA_URL}/health")
            if resp.status_code == 200:
                dependencies["opa"] = "UP"
    except Exception:
        pass
        
    status = "healthy" if all(v == "UP" for v in dependencies.values()) else "degraded"
    
    return {
        "status": status, 
        "service": "adaptive-trust-engine", 
        "version": "1.0.0",
        "uptime": "N/A", # Simplified for now
        "build": "stable",
        "dependencies": dependencies
    }
