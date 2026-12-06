from typing import Dict, Any, List
from app.schemas.analyze import FeatureExplanation

FEATURE_DESCRIPTIONS = {
    "brand_impersonation": "Contains popular brand names in subdomains or paths",
    "has_ip_address": "Uses IP address instead of domain name",
    "subdomain_count": "Number of subdomains in URL",
    "login_keyword": "Presence of login/auth keywords",
    "verify_keyword": "Presence of account verification keywords",
    "urgency_keyword": "Presence of urgency/alert keywords",
    "typosquatting": "Character substitution imitating known brand domain",
    "combosquatting": "Brand name combined with suspicious terms",
    "idn_homograph": "Unicode non-ASCII characters in domain",
    "is_shortened": "Uses link shortening service",
    "url_entropy": "Randomness/entropy of characters in URL",
    "is_https": "Uses HTTPS encrypted protocol",
    "url_length": "Overall character length of URL",
    "redirect_count": "Number of redirect hops",
    "has_external_form": "Submits form data to third-party domain",
    "password_field_present": "Contains password input fields",
    "obfuscated_js_score": "Presence of obfuscated JavaScript code"
}

def generate_explanations(features: Dict[str, Any], feature_importances: Dict[str, float], ml_prob: float) -> List[FeatureExplanation]:
    explanations = []

    for f_name, f_val in features.items():
        importance = feature_importances.get(f_name, 0.05)
        desc = FEATURE_DESCRIPTIONS.get(f_name, f_name.replace("_", " ").title())

        # High risk contributors
        if f_name in ["brand_impersonation", "has_ip_address", "typosquatting", "combosquatting", "idn_homograph"] and f_val == 1:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="high_risk",
                contribution=round(0.25 + importance * 0.5, 3),
                description=f"CRITICAL: {desc} (Detected)"
            ))

        elif f_name in ["login_keyword", "verify_keyword", "urgency_keyword", "is_shortened"] and f_val == 1:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="medium_risk",
                contribution=round(0.15 + importance * 0.3, 3),
                description=f"WARNING: {desc} (Detected)"
            ))

        elif f_name == "subdomain_count" and f_val >= 3:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="medium_risk",
                contribution=round(0.12 + importance * 0.2, 3),
                description=f"WARNING: Excessive subdomains ({f_val} subdomains)"
            ))

        elif f_name == "url_entropy" and isinstance(f_val, (int, float)) and f_val > 4.5:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="medium_risk",
                contribution=round(0.10 + importance * 0.2, 3),
                description=f"High character entropy ({f_val})"
            ))

        elif f_name == "has_external_form" and f_val == 1:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="high_risk",
                contribution=round(0.18 + importance * 0.3, 3),
                description="Form data submitted to external domain"
            ))

        elif f_name == "redirect_count" and f_val >= 2:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="medium_risk",
                contribution=round(0.14 + importance * 0.2, 3),
                description=f"Multiple redirects detected ({f_val} hops)"
            ))

        # Safe factors
        elif f_name == "is_https" and f_val == 1:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="safe",
                contribution=round(-0.15, 3),
                description="Valid HTTPS transport encryption enabled"
            ))

        elif f_name == "subdomain_count" and f_val == 0:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="safe",
                contribution=round(-0.08, 3),
                description="Clean domain hierarchy (0 subdomains)"
            ))

        elif f_name in ["brand_impersonation", "has_ip_address", "typosquatting"] and f_val == 0:
            explanations.append(FeatureExplanation(
                feature=f_name,
                impact="safe",
                contribution=round(-0.05, 3),
                description=f"No {f_name.replace('_', ' ')} detected"
            ))

    # Sort explanations by risk contribution magnitude
    explanations.sort(key=lambda x: abs(x.contribution), reverse=True)
    return explanations[:8]
