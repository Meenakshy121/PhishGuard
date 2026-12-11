
# Risk points assigned to each severity
SEVERITY_POINTS = {
    "High": 30,
    "Medium": 15,
    "Low": 5
}


def calculate_risk(findings):
    score = 0
    scoring_details = []

    # Store the highest severity for each unique indicator
    processed_indicators = {}

    for finding in findings:
        indicator = finding.get("indicator", "").strip()
        severity = finding.get("severity", "Low")

        if not indicator:
            continue

        # Normalize indicator to avoid case-sensitive duplicates
        indicator_key = indicator.lower()

        if severity not in SEVERITY_POINTS:
            continue

        # Keep the highest severity if an indicator appears more than once
        if indicator_key not in processed_indicators:
            processed_indicators[indicator_key] = {
                "indicator": indicator,
                "severity": severity
            }
        else:
            current_severity = processed_indicators[indicator_key]["severity"]

            if SEVERITY_POINTS[severity] > SEVERITY_POINTS[current_severity]:
                processed_indicators[indicator_key] = {
                    "indicator": indicator,
                    "severity": severity
                }

    # Calculate points after duplicate handling
    for item in processed_indicators.values():
        severity = item["severity"]
        points = SEVERITY_POINTS[severity]

        score += points

        scoring_details.append({
            "indicator": item["indicator"],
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
