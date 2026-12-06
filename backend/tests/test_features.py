from app.services.feature_extractor import extract_url_features

def test_feature_extraction_legitimate():
    url = "https://www.google.com/search?q=cybersecurity"
    feats = extract_url_features(url)

    assert feats["url_length"] == len(url)
    assert feats["is_https"] == 1
    assert feats["has_ip_address"] == 0
    assert feats["brand_impersonation"] == 0
    assert feats["subdomain_count"] == 1  # 'www'

def test_feature_extraction_phishing_typo():
    url = "http://paypa1-security-verification.com/login.php"
    feats = extract_url_features(url)

    assert feats["is_https"] == 0
    assert feats["brand_impersonation"] == 1
    assert feats["typosquatting"] == 1
    assert feats["login_keyword"] == 1
    assert feats["verify_keyword"] == 1

def test_shortened_url_detection():
    url = "http://bit.ly/xyz123"
    feats = extract_url_features(url, redirect_count=1)

    assert feats["is_shortened"] == 1
