import os
import json
from typing import Dict, Any, Tuple

MODEL_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "..", "..", "models"))
MODEL_PATH = os.path.join(MODEL_DIR, "trained_model.joblib")
METADATA_PATH = os.path.join(MODEL_DIR, "model_metadata.json")

_model_cache = None
_metadata_cache = None

def load_model_and_metadata(reload: bool = False):
    global _model_cache, _metadata_cache
    if reload:
        _metadata_cache = None

    if _model_cache is None and os.path.exists(MODEL_PATH):
        try:
            import joblib
            _model_cache = joblib.load(MODEL_PATH)
        except Exception as e:
            print(f"Error loading trained model: {e}")

    if _metadata_cache is None and os.path.exists(METADATA_PATH):
        try:
            with open(METADATA_PATH, "r") as f:
                _metadata_cache = json.load(f)
        except Exception as e:
            print(f"Error loading model metadata: {e}")

    return _model_cache, _metadata_cache

def predict_url_phishing_probability(features: Dict[str, Any]) -> Tuple[float, Dict[str, float], str]:
    model, metadata = load_model_and_metadata()
    model_version = metadata.get("version", "2.0.0") if metadata else "2.0.0"
    feature_importances = metadata.get("feature_importance", {}) if metadata else {
        "brand_impersonation": 0.28, "has_ip_address": 0.22,
        "login_keyword": 0.14, "subdomain_count": 0.12, "url_entropy": 0.08
    }

    if model is not None and metadata is not None:
        try:
            import pandas as pd
            feature_names = metadata.get("feature_names", list(features.keys()))
            input_data = pd.DataFrame([{col: features.get(col, 0) for col in feature_names}])
            prob = float(model.predict_proba(input_data)[0, 1])
            return prob, feature_importances, model_version
        except Exception as e:
            print(f"Inference warning, using heuristic fallback: {e}")

    # Heuristic fallback engine
    risk_points = 0.0

    if features.get("brand_impersonation", 0) == 1: risk_points += 0.35
    if features.get("has_ip_address", 0) == 1: risk_points += 0.30
    if features.get("login_keyword", 0) == 1: risk_points += 0.15
    if features.get("verify_keyword", 0) == 1: risk_points += 0.15
    if features.get("is_shortened", 0) == 1: risk_points += 0.15
    if features.get("subdomain_count", 0) >= 3: risk_points += 0.15
    if features.get("is_https", 1) == 0: risk_points += 0.10

    prob = min(0.99, max(0.01, risk_points))
    return prob, feature_importances, "2.0.0-adaptive"
