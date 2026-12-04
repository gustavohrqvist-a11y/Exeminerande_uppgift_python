
from fastapi import FastAPI
from src.schemas import UrlRequest, AnalysisResponse, RiskLevel

app = FastAPI()


@app.get("/health")
def health_check():
    return {"status": "ok"}


@app.post("/analyze", response_model=AnalysisResponse)
def analyze(request: UrlRequest):
    return AnalysisResponse(
        risk_level=RiskLevel.LAG,
        explanations=[
            "Detta är ett tillfälligt testsvar. Denna URL har inte analyserats än."
        ],
        recommendation="Var alltid försiktig med okända länkar.",
        disclaimer=(
            "Analysen garanterar inte att webbplatsen är säker. "
            "Använd alltid sunt förnuft och var försiktig med okända länkar."
        )
    )
