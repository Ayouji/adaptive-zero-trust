from fastapi import FastAPI
from src.api.router import router

app = FastAPI(
    title="Adaptive Trust Engine (V1 MVP)",
    description="Dynamic Zero Trust Access Control Engine",
    version="1.0.0"
)

# Include the main router
app.include_router(router, prefix="/decision")

@app.get("/health")
async def health():
    return {"status": "healthy", "service": "adaptive-trust-engine"}
