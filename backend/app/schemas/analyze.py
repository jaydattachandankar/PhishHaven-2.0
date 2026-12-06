from pydantic import BaseModel, HttpUrl, Field
from typing import List, Dict, Any, Optional
from datetime import datetime

class AnalyzeRequest(BaseModel):
    url: str = Field(..., description="The URL to analyze", example="https://example.com/login")

class RedirectHop(BaseModel):
    step: int
    url: str
    status_code: int
    safe: bool = True
    reason: Optional[str] = None

class FeatureExplanation(BaseModel):
    feature: str
    impact: str  # "high_risk", "medium_risk", "low_risk", "safe"
    contribution: float
    description: str

class AnalyzeResponse(BaseModel):
    id: Optional[int] = None
    url: str
    normalized_url: str
    classification: str  # "Safe", "Suspicious", "Phishing"
    risk_score: int       # 0 to 100
    confidence: float     # 0.0 to 1.0
    reasons: List[str]
    feature_explanations: List[FeatureExplanation]
    features: Dict[str, Any]
    redirect_chain: List[RedirectHop]
    webpage_analysis: Dict[str, Any]
    model_version: str
    analysis_time_ms: float
    timestamp: str

class FeedbackRequest(BaseModel):
    analysis_id: Optional[int] = None
    url: str
    user_feedback: str  # "correct", "false_positive", "false_negative"
    comments: Optional[str] = None

class FeedbackResponse(BaseModel):
    status: str
    message: str

class ModelInfoResponse(BaseModel):
    model_name: str
    version: str
    training_date: str
    dataset_version: str
    metrics: Dict[str, Any]
    feature_importance: Dict[str, float]
    all_models_compared: List[Dict[str, Any]]

class StatisticsResponse(BaseModel):
    total_analyzed: int
    safe_count: int
    suspicious_count: int
    phishing_count: int
    average_risk_score: float
    average_analysis_time_ms: float
    recent_trend: List[Dict[str, Any]]
