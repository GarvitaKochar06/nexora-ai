from fastapi import APIRouter
from app.api.v1.endpoints.risk_analyzer import router as risk_analyzer_router

api_router = APIRouter()

@api_router.get("/health", tags=["Health"])
def health_check():
    return {"status": "healthy"}

api_router.include_router(risk_analyzer_router, prefix="/risk-analyzer", tags=["Risk Analyzer"])

