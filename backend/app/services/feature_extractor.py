import re
import math
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, List

KNOWN_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly",
    "adf.ly", "bit.do", "cutt.ly", "rb.gy", "rebrand.ly", "shorturl.at"
}

POPULAR_BRANDS = [
    "paypal", "apple", "google", "microsoft", "amazon", "netflix",
    "facebook", "instagram", "chase", "wellsfargo", "bankofamerica",
    "coinbase", "binance", "metamask", "steam", "dropbox"
]

PHISHING_KEYWORDS = {
    "login": ["login", "signin", "auth", "portal", "account"],
    "banking": ["bank", "secure", "pay", "billing", "wallet", "crypto", "card", "vault"],
    "verify": ["verify", "confirm", "validation", "update", "restore", "security", "protect"],
    "urgency": ["alert", "urgent", "action", "warning", "expire", "suspended", "notice", "restricted"]
}

def calculate_entropy(text: str) -> float:
    if not text:
        return 0.0
    prob = [float(text.count(c)) / len(text) for c in set(text)]
    return round(-sum(p * math.log2(p) for p in prob), 4)

def check_ip_in_url(domain: str) -> bool:
    ip_pattern = r"^(\d{1,3}\.){3}\d{1,3}$"
    return bool(re.match(ip_pattern, domain))

def extract_url_features(url: str, redirect_count: int = 0, webpage_meta: Dict[str, Any] = None) -> Dict[str, Any]:
    if webpage_meta is None:
        webpage_meta = {}

    parsed = urlparse(url)
    domain = parsed.hostname or ""
    path = parsed.path or ""
    query = parsed.query or ""

    # Subdomains calculation
    domain_parts = domain.split(".")
    subdomain_count = max(0, len(domain_parts) - 2) if len(domain_parts) >= 2 else 0
    tld = domain_parts[-1] if len(domain_parts) > 1 else ""

    # Character counts
    special_chars = r"[!@#$%^&*()_+=~`{\}\[\]|\\:;\"'<>,?/-]"
    special_count = len(re.findall(special_chars, url))
    digit_count = sum(c.isdigit() for c in url)
    dot_count = url.count(".")
    hyphen_count = url.count("-")
    encoded_count = len(re.findall(r"%[0-9a-fA-F]{2}", url))

    # Keyword features
    url_lower = url.lower()
    domain_lower = domain.lower()

    login_flag = any(kw in url_lower for kw in PHISHING_KEYWORDS["login"])
    banking_flag = any(kw in url_lower for kw in PHISHING_KEYWORDS["banking"])
    verify_flag = any(kw in url_lower for kw in PHISHING_KEYWORDS["verify"])
    urgency_flag = any(kw in url_lower for kw in PHISHING_KEYWORDS["urgency"])

    # Brand impersonation & typo/combosquatting detection
    brand_impersonated = False
    typo_flag = False
    combo_flag = False

    for brand in POPULAR_BRANDS:
        if brand in url_lower:
            # If brand is in URL but not the primary domain, flag combosquat/impersonation
            if not (domain_lower == f"{brand}.com" or domain_lower.endswith(f".{brand}.com")):
                brand_impersonated = True
                combo_flag = True
        
        # Check simple typosquatting substitution (e.g. paypa1, g00gle)
        typo_patterns = [
            brand.replace("o", "0"),
            brand.replace("l", "1"),
            brand.replace("i", "1"),
            brand.replace("e", "3"),
            brand.replace("a", "@")
        ]
        for typo in typo_patterns:
            if typo != brand and typo in domain_lower:
                typo_flag = True
                brand_impersonated = True

    # Shortener check
    is_shortened = (domain_lower in KNOWN_SHORTENERS) or (len(domain) <= 7 and redirect_count > 0)

    # IDN Homograph check (non-ascii characters in domain)
    idn_flag = False
    try:
        domain.encode("ascii")
    except UnicodeEncodeError:
        idn_flag = True

    features = {
        "url_length": len(url),
        "domain_length": len(domain),
        "path_length": len(path),
        "query_length": len(query),
        "dot_count": dot_count,
        "hyphen_count": hyphen_count,
        "digit_count": digit_count,
        "special_char_count": special_count,
        "subdomain_count": subdomain_count,
        "parameter_count": len(parse_qs(query)),
        "has_ip_address": 1 if check_ip_in_url(domain) else 0,
        "url_entropy": calculate_entropy(url),
        "is_https": 1 if parsed.scheme.lower() == "https" else 0,
        "encoding_count": encoded_count,
        "symbol_density": round(special_count / max(1, len(url)), 4),
        "login_keyword": 1 if login_flag else 0,
        "banking_keyword": 1 if banking_flag else 0,
        "verify_keyword": 1 if verify_flag else 0,
        "urgency_keyword": 1 if urgency_flag else 0,
        "brand_impersonation": 1 if brand_impersonated else 0,
        "typosquatting": 1 if typo_flag else 0,
        "combosquatting": 1 if combo_flag else 0,
        "idn_homograph": 1 if idn_flag else 0,
        "is_shortened": 1 if is_shortened else 0,
        "redirect_count": redirect_count,
        "has_external_form": 1 if webpage_meta.get("external_form_actions", 0) > 0 else 0,
        "password_field_present": 1 if webpage_meta.get("password_field_count", 0) > 0 else 0,
        "obfuscated_js_score": webpage_meta.get("obfuscated_js_score", 0)
    }

    return features
