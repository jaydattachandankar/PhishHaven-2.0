import re
from bs4 import BeautifulSoup
from urllib.parse import urlparse
from typing import Dict, Any, Optional

SUSPICIOUS_KEYWORDS = [
    "verify account", "update password", "confirm identity", "security alert",
    "unusual activity", "billing update", "account suspended", "login to restore",
    "banking portal", "urgent action required", "crypto wallet"
]

OBFUSCATED_JS_PATTERNS = [
    r"\beval\s*\(", r"\bunescape\s*\(", r"\bdocument\.write\s*\(",
    r"\bbtoa\s*\(", r"\batob\s*\(", r"\bString\.fromCharCode\b",
    r"\\x[0-9a-fA-F]{2}", r"\\u[0-9a-fA-F]{4}"
]

def analyze_webpage_structure(html: Optional[str], page_url: str) -> Dict[str, Any]:
    """
    Parses HTML safely and extracts webpage structural features.
    """
    result = {
        "html_available": False,
        "html_length": 0,
        "form_count": 0,
        "password_field_count": 0,
        "otp_field_count": 0,
        "external_form_actions": 0,
        "iframe_count": 0,
        "hidden_element_count": 0,
        "obfuscated_js_score": 0,
        "suspicious_keyword_count": 0,
        "external_resource_ratio": 0.0,
        "brand_impersonation_text": False
    }

    if not html:
        return result

    result["html_available"] = True
    result["html_length"] = len(html)
    parsed_page_url = urlparse(page_url)
    page_domain = parsed_page_url.hostname.lower() if parsed_page_url.hostname else ""

    soup = BeautifulSoup(html, "html.parser")

    # Form analysis
    forms = soup.find_all("form")
    result["form_count"] = len(forms)
    
    for form in forms:
        action = form.get("action", "")
        if action and action.startswith(("http://", "https://")):
            parsed_action = urlparse(action)
            if parsed_action.hostname and parsed_action.hostname.lower() != page_domain:
                result["external_form_actions"] += 1

    # Inputs analysis
    inputs = soup.find_all("input")
    for inp in inputs:
        inp_type = str(inp.get("type", "")).lower()
        inp_name = str(inp.get("name", "")).lower() + " " + str(inp.get("id", "")).lower()
        
        if inp_type == "password" or "pass" in inp_name:
            result["password_field_count"] += 1
        if "otp" in inp_name or "token" in inp_name or "2fa" in inp_name or "code" in inp_name:
            result["otp_field_count"] += 1
        if inp_type == "hidden":
            result["hidden_element_count"] += 1

    # Iframes
    iframes = soup.find_all("iframe")
    result["iframe_count"] = len(iframes)

    # Obfuscated JS check
    scripts = soup.find_all("script")
    js_content = " ".join([s.string or "" for s in scripts if s.string])
    obf_matches = 0
    for pattern in OBFUSCATED_JS_PATTERNS:
        matches = re.findall(pattern, js_content, re.IGNORECASE)
        obf_matches += len(matches)
    result["obfuscated_js_score"] = obf_matches

    # Text keyword inspection
    page_text = soup.get_text(separator=" ").lower()
    text_matches = sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in page_text)
    result["suspicious_keyword_count"] = text_matches
    result["brand_impersonation_text"] = text_matches >= 2

    # External resource ratio (img, script, link)
    resources = soup.find_all(["img", "script", "link"])
    total_res = len(resources)
    ext_res = 0
    for res in resources:
        src = res.get("src") or res.get("href")
        if src and src.startswith(("http://", "https://")):
            p = urlparse(src)
            if p.hostname and p.hostname.lower() != page_domain:
                ext_res += 1
    
    if total_res > 0:
        result["external_resource_ratio"] = round(ext_res / total_res, 3)

    return result
