from fastapi import FastAPI
from src.api.router import router

app = FastAPI(
    title="Adaptive Trust Engine (V1 MVP)",
    description="Dynamic Zero Trust Access Control Engine",
    version="1.0.0"
)

# Include the main router without prefix so Nginx auth_request hits /auth/verify
app.include_router(router)

@app.get("/health")
async def health():
    return {"status": "healthy", "service": "adaptive-trust-engine"}
