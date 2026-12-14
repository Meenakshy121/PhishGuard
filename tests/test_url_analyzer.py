
from analyzers.url_analyzer import analyze_url


def test_normal_https_url():
    result = analyze_url("https://example.com")

    assert "error" not in result
    assert result["domain"] == "example.com"
    assert result["total_findings"] == 0
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low Risk"


def test_ip_address_detection():
    result = analyze_url("http://192.168.1.10/login")

    assert "error" not in result
    assert any(
        finding["indicator"] == "IP address used in URL"
        for finding in result["findings"]
    )
    assert result["risk_score"] == 35


def test_url_shortener_detection():
    result = analyze_url("https://bit.ly/example")

    assert any(
        finding["indicator"] == "URL shortener detected"
        for finding in result["findings"]
    )
    assert result["risk_score"] == 15


def test_multiple_suspicious_hostname_keywords():
    result = analyze_url("https://secure-login.example.com")

    assert any(
        finding["indicator"] == "Multiple suspicious keywords in hostname"
        for finding in result["findings"]
    )


def test_single_keyword_in_path_is_not_flagged():
    result = analyze_url("http://example.com/verify-account")

    assert not any(
        finding["indicator"] == "Multiple suspicious keywords in hostname"
        for finding in result["findings"]
    )


def test_misleading_brand_domain_detection():
    result = analyze_url("https://paypal.com.example.org/login")

    assert any(
        finding["indicator"] == "Possible misleading paypal domain"
        for finding in result["findings"]
    )


def test_at_symbol_detection():
    result = analyze_url("https://example.com@evil.example.org")

    assert any(
        finding["indicator"] == "URL contains @ symbol"
        for finding in result["findings"]
    )


def test_punycode_detection():
    result = analyze_url("https://xn--pple-43d.com")

    assert any(
        finding["indicator"] == "Punycode domain detected"
        for finding in result["findings"]
    )


def test_invalid_url_without_http_scheme():
    result = analyze_url("example.com")

    assert "error" in result


def test_empty_url():
    result = analyze_url("")

    assert "error" in result


# Additional tests for improved detection


def test_google_india_is_not_flagged_as_misleading():
    result = analyze_url("https://google.co.in")

    assert "error" not in result
    assert not any(
        finding["indicator"] == "Possible misleading google domain"
        for finding in result["findings"]
    )


def test_amazon_india_is_not_flagged_as_misleading():
    result = analyze_url("https://amazon.in")

    assert "error" not in result
    assert not any(
        finding["indicator"] == "Possible misleading amazon domain"
        for finding in result["findings"]
    )


def test_unicode_homograph_detection():
    result = analyze_url("https://аpple.com")

    assert "error" not in result
    assert any(
        finding["indicator"] == "Possible Unicode homograph detected"
        for finding in result["findings"]
    )


def test_decimal_ip_detection():
    result = analyze_url("http://2130706433")

    assert "error" not in result
    assert any(
        finding["indicator"] == "Obfuscated IP address"
        for finding in result["findings"]
    )


def test_hexadecimal_ip_detection():
    result = analyze_url("http://0x7f000001")

    assert "error" not in result
    assert any(
        finding["indicator"] == "Obfuscated IP address"
        for finding in result["findings"]
    )


def test_invalid_hostname_is_rejected():
    result = analyze_url("https://www.poki..com")

    assert "error" in result


def test_paypal_login_subdomain_is_flagged():
    result = analyze_url("https://paypal-login.evil.com")

    assert "error" not in result
    assert any(
        finding["indicator"] == "Possible misleading paypal domain"
        for finding in result["findings"]
    )
