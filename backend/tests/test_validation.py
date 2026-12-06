import pytest
from app.security.ssrf import validate_and_normalize_url, is_ip_private

def test_valid_urls():
    valid, norm, domain = validate_and_normalize_url("https://example.com/path?arg=1")
    assert valid is True
    assert norm == "https://example.com/path?arg=1"
    assert domain == "example.com"

def test_missing_scheme_defaults_to_https():
    valid, norm, domain = validate_and_normalize_url("google.com")
    assert valid is True
    assert norm.startswith("https://")
    assert domain == "google.com"

def test_rejects_unsupported_protocol():
    valid, err, _ = validate_and_normalize_url("ftp://files.example.com")
    assert valid is False
    assert "Unsupported protocol" in err

def test_ssrf_blocks_localhost():
    valid, err, _ = validate_and_normalize_url("http://localhost:8000/secret")
    assert valid is False
    assert "SSRF" in err or "blocked" in err

def test_ssrf_blocks_private_ips():
    assert is_ip_private("127.0.0.1") is True
    assert is_ip_private("10.0.0.1") is True
    assert is_ip_private("192.168.1.100") is True
    assert is_ip_private("169.254.169.254") is True
    assert is_ip_private("8.8.8.8") is False

    valid, err, _ = validate_and_normalize_url("http://127.0.0.1/admin")
    assert valid is False
    assert "blocked" in err
