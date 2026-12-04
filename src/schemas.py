
from pydantic import BaseModel, HttpUrl, Field
from enum import Enum


class UrlRequest(BaseModel):
    url: HttpUrl = Field(max_length=2048)


class RiskLevel(str, Enum):
    LAG = "Låg"
    FORHOJD = "Förhöjd"
    HOG = "Hög"
    KUNDE_INTE_KONTROLLERAS = "Kunde inte kontrolleras"


class AnalysisResponse(BaseModel):
    risk_level: RiskLevel
    explanations: list[str]
    recommendation: str
    disclaimer: str
