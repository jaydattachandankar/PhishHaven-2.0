import requests
from typing import List, Dict, Any, Optional
from app.security.ssrf import validate_and_normalize_url, is_ip_private

MAX_REDIRECT_HOPS = 5
REQUEST_TIMEOUT_SECONDS = 3.0
MAX_RESPONSE_BYTES = 1_048_576  # 1 MB limit

DEFAULT_HEADERS = {
    "User-Agent": "PhishHaven-SafetyResolver/2.0 (+https://phishhaven.sec/bot)"
}

def resolve_url_redirects(initial_url: str) -> tuple[List[Dict[str, Any]], Optional[str], Optional[str]]:
    """
    Safely resolves URL redirects with hop limits, SSRF protection, and response size limits.
    Returns: (redirect_chain, final_url, html_content)
    """
    chain = []
    current_url = initial_url
    html_content = None

    session = requests.Session()
    session.max_redirects = 1

    for step in range(1, MAX_REDIRECT_HOPS + 1):
        is_valid, normalized_url, domain = validate_and_normalize_url(current_url)
        if not is_valid:
            chain.append({
                "step": step,
                "url": current_url,
                "status_code": 403,
                "safe": False,
                "reason": normalized_url
            })
            break

        try:
            # Stream response to limit byte size safely
            resp = session.get(
                normalized_url,
                allow_redirects=False,
                timeout=REQUEST_TIMEOUT_SECONDS,
                headers=DEFAULT_HEADERS,
                stream=True
            )

            status_code = resp.status_code
            chain.append({
                "step": step,
                "url": normalized_url,
                "status_code": status_code,
                "safe": True,
                "reason": f"HTTP Status {status_code}"
            })

            # Check if redirect (301, 302, 303, 307, 308)
            if status_code in (301, 302, 303, 307, 308) and "Location" in resp.headers:
                next_url = resp.headers["Location"]
                # Handle relative redirect URLs
                if not next_url.startswith(("http://", "https://")):
                    from urllib.parse import urljoin
                    next_url = urljoin(normalized_url, next_url)
                
                current_url = next_url
                continue
            else:
                # Read initial HTML chunk safely (up to 1MB)
                content_bytes = bytearray()
                for chunk in resp.iter_content(chunk_size=8192):
                    content_bytes.extend(chunk)
                    if len(content_bytes) >= MAX_RESPONSE_BYTES:
                        break
                try:
                    html_content = content_bytes.decode("utf-8", errors="ignore")
                except Exception:
                    html_content = ""
                break

        except requests.exceptions.Timeout:
            chain.append({
                "step": step,
                "url": normalized_url,
                "status_code": 408,
                "safe": False,
                "reason": "Connection timed out during resolution."
            })
            break
        except requests.exceptions.RequestException as e:
            chain.append({
                "step": step,
                "url": normalized_url,
                "status_code": 500,
                "safe": False,
                "reason": f"Resolution error: {str(e)}"
            })
            break

    final_url = chain[-1]["url"] if chain else initial_url
    return chain, final_url, html_content
