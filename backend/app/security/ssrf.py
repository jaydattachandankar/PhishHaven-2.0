import socket
import ipaddress
import re
from urllib.parse import urlparse, urlunparse

PRIVATE_IP_RANGES = [
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
]

BLOCKED_HOSTNAMES = {"localhost", "localhost.localdomain", "broadcasthost", "local", "internal"}

def is_ip_private(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str)
        for net in PRIVATE_IP_RANGES:
            if ip in net:
                return True
        return False
    except ValueError:
        return False

def validate_and_normalize_url(raw_url: str) -> tuple[bool, str, str]:
    """
    Validates and normalizes raw input URL.
    Returns: (is_valid, normalized_url_or_error_msg, domain)
    """
    if not raw_url or not isinstance(raw_url, str):
        return False, "URL cannot be empty.", ""

    cleaned = raw_url.strip()
    
    # Check for unsupported schemes or missing schemes
    if cleaned.lower().startswith(("javascript:", "data:", "file:", "vbscript:", "about:", "mailto:")):
        return False, "Unsupported protocol. Only HTTP and HTTPS are permitted.", ""

    if not re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", cleaned):
        cleaned = "https://" + cleaned

    try:
        parsed = urlparse(cleaned)
    except Exception as e:
        return False, f"Malformed URL: {str(e)}", ""

    if parsed.scheme not in ("http", "https"):
        return False, f"Unsupported protocol '{parsed.scheme}'. Only HTTP and HTTPS are permitted.", ""

    hostname = parsed.hostname
    if not hostname:
        return False, "Invalid URL host.", ""

    hostname_lower = hostname.lower()

    if hostname_lower in BLOCKED_HOSTNAMES or hostname_lower.endswith(".local") or hostname_lower.endswith(".internal"):
        return False, f"Access to internal domain '{hostname}' is blocked for security (SSRF prevention).", ""

    # Check direct IP input
    if is_ip_private(hostname_lower):
        return False, f"Access to private IP range '{hostname}' is blocked for security (SSRF prevention).", ""

    # Try resolving host to check resolved IP against private networks
    try:
        ip_list = socket.gethostbyname_ex(hostname_lower)[2]
        for ip in ip_list:
            if is_ip_private(ip):
                return False, f"Domain '{hostname}' resolves to restricted private IP '{ip}' (SSRF prevention).", ""
    except socket.gaierror:
        # DNS resolution failure is handled gracefully during feature extraction
        pass
    except Exception:
        pass

    # Punycode encoding for IDN domains
    try:
        encoded_host = hostname_lower.encode("idna").decode("ascii")
    except Exception:
        encoded_host = hostname_lower

    port_str = f":{parsed.port}" if parsed.port and parsed.port not in (80, 443) else ""
    path = parsed.path if parsed.path else ""
    query = f"?{parsed.query}" if parsed.query else ""
    fragment = f"#{parsed.fragment}" if parsed.fragment else ""

    normalized_url = f"{parsed.scheme}://{encoded_host}{port_str}{path}{query}{fragment}"
    return True, normalized_url, encoded_host
