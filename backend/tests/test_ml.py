from app.services.risk_scorer import compute_risk_score

def test_risk_scoring_phishing():
    features = {
        "has_ip_address": 1,
        "brand_impersonation": 1,
        "login_keyword": 1,
        "verify_keyword": 1,
        "subdomain_count": 4,
        "is_https": 0,
        "url_entropy": 5.2
    }
    webpage_meta = {"external_form_actions": 1, "password_field_count": 1}

    score, classification, confidence, reasons = compute_risk_score(
        ml_prob=0.92,
        features=features,
        redirect_count=3,
        webpage_meta=webpage_meta
    )

    assert score >= 70
    assert classification == "Phishing"
    assert confidence > 0.80
    assert len(reasons) >= 3

def test_risk_scoring_safe():
    features = {
        "has_ip_address": 0,
        "brand_impersonation": 0,
        "login_keyword": 0,
        "verify_keyword": 0,
        "subdomain_count": 0,
        "is_https": 1,
        "url_entropy": 3.1
    }
    webpage_meta = {}

    score, classification, confidence, reasons = compute_risk_score(
        ml_prob=0.05,
        features=features,
        redirect_count=0,
        webpage_meta=webpage_meta
    )

    assert score < 30
    assert classification == "Safe"
