
from detection.risk_scoring import calculate_risk

# Test findings
test_findings = [
    {
        "indicator": "IP address used in URL",
        "severity": "High"
    },
    {
        "indicator": "Unencrypted HTTP connection",
        "severity": "Low"
    },
    {
        "indicator": "Suspicious keyword: login",
        "severity": "Low"
    }
]

result = calculate_risk(test_findings)

print("PHISHGUARD RISK ASSESSMENT")
print("-------------------------")

print("Risk Score:", result["risk_score"])
print("Risk Level:", result["risk_level"])

print("\nScoring Details:")

for item in result["scoring_details"]:
    print(
        item["indicator"],
        "|",
        item["severity"],
        "|",
        item["points"], "points"
    )
