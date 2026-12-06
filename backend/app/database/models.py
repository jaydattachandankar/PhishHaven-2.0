from sqlalchemy import Column, Integer, String, Float, DateTime, ForeignKey, Text
from sqlalchemy.orm import declarative_base, relationship
from datetime import datetime

Base = declarative_base()
    
class URLModel(Base):
    __tablename__ = "urls"

    id = Column(Integer, primary_key=True, index=True)
    original_url = Column(Text, nullable=False)
    normalized_url = Column(Text, nullable=False, index=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    analyses = relationship("AnalysisResultModel", back_populates="url_rel", cascade="all, delete-orphan")

class AnalysisResultModel(Base):
    __tablename__ = "analysis_results"

    id = Column(Integer, primary_key=True, index=True)
    url_id = Column(Integer, ForeignKey("urls.id"), nullable=False)
    classification = Column(String(50), nullable=False)
    risk_score = Column(Integer, nullable=False)
    confidence = Column(Float, nullable=False)
    model_version = Column(String(50), nullable=False)
    analysis_time_ms = Column(Float, nullable=False)
    reasons_json = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    url_rel = relationship("URLModel", back_populates="analyses")
    features_rel = relationship("ExtractedFeatureModel", back_populates="analysis_rel", cascade="all, delete-orphan")
    feedbacks_rel = relationship("FeedbackModel", back_populates="analysis_rel", cascade="all, delete-orphan")

class ExtractedFeatureModel(Base):
    __tablename__ = "extracted_features"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analysis_results.id"), nullable=False)
    feature_name = Column(String(100), nullable=False)
    feature_value = Column(String(255), nullable=False)

    analysis_rel = relationship("AnalysisResultModel", back_populates="features_rel")

class FeedbackModel(Base):
    __tablename__ = "feedback"

    id = Column(Integer, primary_key=True, index=True)
    analysis_id = Column(Integer, ForeignKey("analysis_results.id"), nullable=True)
    url = Column(Text, nullable=False)
    user_feedback = Column(String(50), nullable=False)
    comments = Column(Text, nullable=True)
    created_at = Column(DateTime, default=datetime.utcnow)

    analysis_rel = relationship("AnalysisResultModel", back_populates="feedbacks_rel")

class ModelVersionModel(Base):
    __tablename__ = "model_versions"

    id = Column(Integer, primary_key=True, index=True)
    model_name = Column(String(100), nullable=False)
    version = Column(String(50), nullable=False)
    dataset_version = Column(String(50), nullable=False)
    metrics_json = Column(Text, nullable=False)
    created_at = Column(DateTime, default=datetime.utcnow)
