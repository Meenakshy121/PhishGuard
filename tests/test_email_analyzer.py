
from analyzers.email_analyzer import analyze_email


def test_email_address_extraction():
    email = """
    From: security@gmail.com
    Reply-To: admin@example.com
    """

    result = analyze_email(email)

    assert "security@gmail.com" in result["email_addresses"]
    assert "admin@example.com" in result["email_addresses"]


def test_duplicate_email_addresses_are_removed():
    email = """
    From: admin@example.com
    Contact: admin@example.com
    """

    result = analyze_email(email)

    assert result["email_addresses"].count("admin@example.com") == 1


def test_url_extraction():
    email = """
    Hello,
    Visit https://example.com and http://test.com
    """

    result = analyze_email(email)

    assert "https://example.com" in result["urls"]
    assert "http://test.com" in result["urls"]


def test_suspicious_keyword_detection():
    email = "Urgent! Please verify your account immediately."

    result = analyze_email(email)

    indicators = [
        finding["indicator"]
        for finding in result["findings"]
    ]

    assert "Suspicious keyword: urgent" in indicators
    assert "Suspicious keyword: verify your account" in indicators


def test_http_link_detection():
    email = "Please visit http://example.com"

    result = analyze_email(email)

    indicators = [
        finding["indicator"]
        for finding in result["findings"]
    ]

    assert "Unencrypted HTTP link" in indicators


def test_punycode_link_detection():
    email = "Visit https://xn--pple-43d.com/login"

    result = analyze_email(email)

    indicators = [
        finding["indicator"]
        for finding in result["findings"]
    ]

    assert "Punycode link detected" in indicators


def test_free_email_provider_detection():
    email = "From: security@gmail.com"

    result = analyze_email(email)

    indicators = [
        finding["indicator"]
        for finding in result["findings"]
    ]

    assert "Free email provider detected" in indicators


def test_normal_email():
    email = """
    From: support@company.com
    Subject: Meeting Reminder

    Hello,
    This is a reminder about our scheduled team meeting tomorrow.
    Regards,
    Support Team
    """

    result = analyze_email(email)

    assert "error" not in result
    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low Risk"


def test_empty_email():
    result = analyze_email("")

    assert "error" in result


def test_invalid_email_input():
    result = analyze_email(None)

    assert "error" in result


def test_risk_assessment_fields():
    result = analyze_email("Urgent! Verify your account.")

    assert "risk_score" in result
    assert "risk_level" in result
    assert "scoring_details" in result
    assert 0 <= result["risk_score"] <= 100
