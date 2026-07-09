from typing import List
from pydantic import BaseModel, Field


class RiskAnalysisRequest(BaseModel):
    """Request schema for initiating website risk analysis."""

    url: str = Field(
        ...,
        description="The URL of the website to analyze."
    )


class RiskAnalysisResponse(BaseModel):
    """Response schema containing the website risk analysis results."""

    url: str = Field(
        ...,
        description="The analyzed website URL."
    )
    risk_score: int = Field(
        ...,
        ge=0,
        le=100,
        description="Calculated risk score ranging from 0 (very safe) to 100 (critical threat)."
    )
    risk_level: str = Field(
        ...,
        description="Risk category level based on score (e.g., 'Low', 'Medium', 'High')."
    )
    explanation: List[str] = Field(
        ...,
        description="A list of findings explaining why the risk score was assigned."
    )
    recommendations: List[str] = Field(
        ...,
        description="A list of actionable steps to lower the risk score."
    )
