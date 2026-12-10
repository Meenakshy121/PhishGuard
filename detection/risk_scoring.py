
# Risk points assigned to each severity
SEVERITY_POINTS = {
    "High": 30,
    "Medium": 15,
    "Low": 5
}


def calculate_risk(findings):

    score = 0
    scoring_details = []
    processed_indicators = set()

    for finding in findings:

        indicator = finding["indicator"]
        severity = finding["severity"]

        # Avoid counting duplicate indicators
        if indicator in processed_indicators:
            continue

        processed_indicators.add(indicator)

        points = SEVERITY_POINTS.get(severity, 0)

        score += points

        scoring_details.append({
            "indicator": indicator,
            "severity": severity,
            "points": points
        })

    # Maximum risk score is 100
    score = min(score, 100)

    # Determine risk classification
    if score >= 50:
        risk_level = "High Risk"

    elif score >= 20:
        risk_level = "Medium Risk"

    else:
        risk_level = "Low Risk"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "scoring_details": scoring_details
    }
