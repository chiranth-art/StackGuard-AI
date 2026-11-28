
from typing import Literal

from pydantic import BaseModel, Field


class Recommendation(BaseModel):
    package: str
    category: Literal[
        "SECURITY",
        "VERSION",
        "MAINTENANCE",
        "LICENSE",
        "SCAN_COVERAGE",
    ]
    priority: Literal[
        "CRITICAL",
        "HIGH",
        "MEDIUM",
        "LOW",
    ]
    title: str
    reason: str
    recommended_action: str
    evidence: list[str] = Field(default_factory=list)


class RecommendationSummary(BaseModel):
    total_recommendations: int
    critical: int
    high: int
    medium: int
    low: int


class RecommendationResponse(BaseModel):
    summary: RecommendationSummary
    recommendations: list[Recommendation] = Field(
        default_factory=list
    )
