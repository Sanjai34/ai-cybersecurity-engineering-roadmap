from fastapi import FastAPI
from pydantic import BaseModel

app = FastAPI(title="AI Security Code Reviewer Analyzer", version="0.1.0", docs_url=None, redoc_url=None)

class HealthResponse(BaseModel):
    status: str
    service: str

@app.get("/health/live", response_model=HealthResponse, include_in_schema=False)
async def liveness() -> HealthResponse:
    return HealthResponse(status="ok", service="analyzer")

@app.get("/health/ready", response_model=HealthResponse, include_in_schema=False)
async def readiness() -> HealthResponse:
    # Add dependency checks when scanner/database integrations are introduced.
    return HealthResponse(status="ok", service="analyzer")

@app.get("/api/v1", tags=["system"])
async def root() -> dict[str, str]:
    return {"service": "analyzer", "version": "v1", "status": "scaffold"}
