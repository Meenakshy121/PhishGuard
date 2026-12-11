
from detection.risk_scoring import calculate_risk


def test_calculate_risk_basic():
    findings = [
        {"indicator": "IP address used in URL", "severity": "High"},
        {"indicator": "Unencrypted HTTP connection", "severity": "Low"},
        {"indicator": "Suspicious keyword: login", "severity": "Low"}
    ]

    result = calculate_risk(findings)

    assert result["risk_score"] == 40
    assert result["risk_level"] == "Medium Risk"


def test_duplicate_indicators_are_not_counted_twice():
    findings = [
        {"indicator": "IP address", "severity": "High"},
        {"indicator": "ip address", "severity": "Low"}
    ]

    result = calculate_risk(findings)

    assert result["risk_score"] == 30
    assert len(result["scoring_details"]) == 1


def test_highest_severity_is_used_for_duplicates():
    findings = [
        {"indicator": "Suspicious domain", "severity": "Low"},
        {"indicator": "Suspicious domain", "severity": "High"}
    ]

    result = calculate_risk(findings)

    assert result["risk_score"] == 30
    assert result["risk_level"] == "Medium Risk"


def test_empty_findings():
    result = calculate_risk([])

    assert result["risk_score"] == 0
    assert result["risk_level"] == "Low Risk"


def test_risk_score_is_capped_at_100():
    findings = [
        {"indicator": f"Indicator {i}", "severity": "High"}
        for i in range(5)
    ]

    result = calculate_risk(findings)

    assert result["risk_score"] == 100
