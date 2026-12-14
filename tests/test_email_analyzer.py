
from analyzers.email_analyzer import analyze_email


def test_email_address_extraction():
    result = analyze_email(
        "Contact admin@example.com for assistance."
    )
    assert "admin@example.com" in result["email_addresses"]


def test_duplicate_email_addresses_are_removed():
    result = analyze_email(
        "admin@example.com admin@example.com"
    )
    assert result["email_addresses"].count("admin@example.com") == 1


def test_url_extraction():
    result = analyze_email(
        "Visit https://example.com/login"
    )
    assert "https://example.com/login" in result["urls"]


def test_suspicious_keyword_detection():
    result = analyze_email(
        "URGENT! Verify your account immediately."
    )
    assert any(
        "Suspicious keyword" in item["indicator"]
        for item in result["findings"]
    )


def test_http_link_detection():
    result = analyze_email(
        "Visit http://example.com/login"
    )
    assert any(
        item["indicator"] == "Unencrypted HTTP link"
        for item in result["findings"]
    )


def test_punycode_link_detection():
    result = analyze_email(
        "Visit https://xn--e1afmkfd.xn--p1ai"
    )
    assert any(
        item["indicator"] == "Punycode link detected"
        for item in result["findings"]
    )


def test_free_email_provider_detection():
    result = analyze_email(
        "From: user@gmail.com\n\nHello."
    )
    assert any(
        item["indicator"] == "Free email provider detected"
        for item in result["findings"]
    )


def test_normal_email():
    result = analyze_email(
        "From: employee@company.com\n\nHello, how are you?"
    )
    assert "error" not in result


def test_empty_email():
    result = analyze_email("")
    assert "error" in result


def test_invalid_email_input():
    result = analyze_email(None)
    assert "error" in result


def test_risk_assessment_fields():
    result = analyze_email("Hello, this is a normal email.")
    assert "risk_score" in result
    assert "risk_level" in result
    assert "scoring_details" in result


def test_sender_is_extracted_from_from_header():
    result = analyze_email(
        "From: security@company.com\n"
        "To: user@example.com\n\n"
        "Please contact support@another.com."
    )

    assert result["email_addresses"]
    assert "Free email provider detected" not in [
        item["indicator"] for item in result["findings"]
    ]


def test_reply_to_domain_mismatch():
    result = analyze_email(
        "From: security@company.com\n"
        "Reply-To: attacker@evil.com\n\n"
        "Please review this message."
    )

    assert any(
        item["indicator"] == "Reply-To domain mismatch"
        for item in result["findings"]
    )


def test_suspicious_url_analysis():
    result = analyze_email(
        "From: user@company.com\n\n"
        "Please login: http://paypal-login.evil.com/account"
    )

    assert any(
        item["indicator"].startswith("URL analysis:")
        for item in result["findings"]
    )


def test_url_trailing_punctuation_removed():
    result = analyze_email(
        "Please visit https://example.com/login."
    )

    assert "https://example.com/login" in result["urls"]
    assert "https://example.com/login." not in result["urls"]


def test_email_without_from_header():
    result = analyze_email(
        "This is a message containing user@example.com."
    )

    assert "error" not in result
    assert "user@example.com" in result["email_addresses"]
