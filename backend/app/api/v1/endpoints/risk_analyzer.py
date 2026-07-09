from fastapi import APIRouter, Depends, HTTPException, status
from app.schemas.risk_analyzer import RiskAnalysisRequest, RiskAnalysisResponse
from app.services.risk_analyzer.service import RiskAnalyzerService

router = APIRouter()


def get_risk_analyzer_service() -> RiskAnalyzerService:
    """Dependency provider for RiskAnalyzerService.
    
    This function will be overridden or configured with actual dependencies
    (e.g., DNS client, WHOIS provider, threat databases) in real deployment.
    """
    return RiskAnalyzerService()


@router.post(
    "/analyze",
    response_model=RiskAnalysisResponse,
    status_code=status.HTTP_200_OK,
    summary="Analyze website risk score",
    description="Evaluates the safety and integrity of a given URL, extracting features and providing explainable score metrics.",
)
async def analyze_website_risk(
    request: RiskAnalysisRequest,
    service: RiskAnalyzerService = Depends(get_risk_analyzer_service),
) -> RiskAnalysisResponse:
    """End-point to trigger website risk analysis.
    
    Validates input URL, runs feature extraction, computes risk scores,
    and returns a detailed explainability breakdown.
    """
    try:
        response = await service.analyze(request)
        return response
    except ValueError as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(e)
        )
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"An unexpected error occurred during analysis: {str(e)}"
        )
