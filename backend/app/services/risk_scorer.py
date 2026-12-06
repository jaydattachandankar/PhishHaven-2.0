from typing import Dict, Any, List, Tuple

SAFE_THRESHOLD = 30
PHISHING_THRESHOLD = 70

def compute_risk_score(ml_prob: float, features: Dict[str, Any], redirect_count: int, webpage_meta: Dict[str, Any]) -> Tuple[int, str, float, List[str]]:
    """
    Computes transparent risk score 0-100, classification, confidence, and primary reasons.
    """
    # 1. Base score from ML model prediction probability (weight 60%)
    score = ml_prob * 60.0

    reasons = []

    # 2. Lexical & Pattern Heuristic Penalties (weight max 20%)
    heuristic_penalty = 0.0

    if features.get("has_ip_address", 0) == 1:
        heuristic_penalty += 8.0
        reasons.append("URL uses a raw IP address instead of a domain name.")

    if features.get("brand_impersonation", 0) == 1:
        heuristic_penalty += 8.0
        reasons.append("URL contains brand impersonation or typosquatting indicators.")

    if features.get("combosquatting", 0) == 1:
        heuristic_penalty += 5.0
        reasons.append("Domain uses suspicious brand combinations (combosquatting).")

    if features.get("idn_homograph", 0) == 1:
        heuristic_penalty += 6.0
        reasons.append("Domain contains Unicode/IDN homograph characters.")

    if features.get("subdomain_count", 0) >= 3:
        heuristic_penalty += 4.0
        reasons.append(f"URL has an excessive number of subdomains ({features.get('subdomain_count')} subdomains).")

    if features.get("login_keyword", 0) == 1 or features.get("verify_keyword", 0) == 1:
        heuristic_penalty += 4.0
        reasons.append("URL contains sensitive authentication/verification keywords.")

    if features.get("is_shortened", 0) == 1:
        heuristic_penalty += 4.0
        reasons.append("URL uses a link-shortening service.")

    if features.get("is_https", 1) == 0:
        heuristic_penalty += 5.0
        reasons.append("URL uses unencrypted HTTP instead of HTTPS.")

    if features.get("url_entropy", 0.0) > 4.5:
        heuristic_penalty += 3.0
        reasons.append("URL path has unusually high character entropy (possible obfuscation).")

    score += min(20.0, heuristic_penalty)

    # 3. Redirect & Webpage Anomalies (weight max 15%)
    webpage_penalty = 0.0

    if redirect_count >= 2:
        webpage_penalty += 6.0
        reasons.append(f"URL undergoes multiple redirects ({redirect_count} redirect hops).")

    if webpage_meta.get("external_form_actions", 0) > 0:
        webpage_penalty += 6.0
        reasons.append("Page submits form data to an external third-party domain.")

    if webpage_meta.get("password_field_count", 0) > 0 and features.get("is_https", 1) == 0:
        webpage_penalty += 8.0
        reasons.append("Unencrypted page requests password input.")

    if webpage_meta.get("obfuscated_js_score", 0) >= 3:
        webpage_penalty += 4.0
        reasons.append("Webpage script contains obfuscated JavaScript patterns.")

    if webpage_meta.get("brand_impersonation_text", False):
        webpage_penalty += 5.0
        reasons.append("Webpage content contains brand impersonation keywords.")

    score += min(15.0, webpage_penalty)

    # 4. Domain & Reputation Fallback Check (weight max 5%)
    if features.get("domain_length", 0) > 30:
        score += 3.0
        reasons.append("Domain length is unusually long.")

    # Clamp score to range [0, 100]
    final_score = int(round(max(0.0, min(100.0, score))))

    # Classification
    if final_score >= PHISHING_THRESHOLD:
        classification = "Phishing"
    elif final_score >= SAFE_THRESHOLD:
        classification = "Suspicious"
    else:
        classification = "Safe"

    # Confidence calculation based on margin from decision boundary
    margin = abs(ml_prob - 0.5) * 2.0  # Range 0.0 to 1.0
    confidence = round(0.70 + (margin * 0.28), 2)  # Range 70% to 98%

    if not reasons or classification == "Safe":
        if classification == "Safe":
            safe_reasons = []
            if features.get("is_https", 1) == 1:
                safe_reasons.append("Valid HTTPS encryption enabled.")
            if features.get("subdomain_count", 0) <= 1:
                safe_reasons.append("Standard domain hierarchy with no suspicious subdomains.")
            if features.get("brand_impersonation", 0) == 0 and features.get("typosquatting", 0) == 0:
                safe_reasons.append("No brand impersonation or typosquatting detected.")
            if redirect_count == 0:
                safe_reasons.append("Direct resolution with no redirect hops.")
            reasons = safe_reasons if safe_reasons else ["Standard lexical structure with valid encryption and no suspicious patterns detected."]
        else:
            reasons.append("Elevated risk detected by machine learning feature analysis.")

    return final_score, classification, confidence, reasons
