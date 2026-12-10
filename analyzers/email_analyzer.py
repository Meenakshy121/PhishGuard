
import re
from urllib.parse import urlparse

from detection.risk_scoring import calculate_risk


SUSPICIOUS_KEYWORDS = [
    "urgent",
    "verify your account",
    "account suspended",
    "password expired",
    "click here",
    "confirm your identity",
    "unusual activity",
    "payment failed",
    "claim your prize",
    "limited time"
]


def analyze_email(email_text):

    findings = []

    if not isinstance(email_text, str) or not email_text.strip():
        return {"error": "Please enter email content."}

    def add_finding(indicator, severity, explanation):
        findings.append({
            "indicator": indicator,
            "severity": severity,
            "explanation": explanation
        })

    # 1. Suspicious keyword detection
    email_lower = email_text.lower()

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in email_lower:
            add_finding(
                f"Suspicious keyword: {keyword}",
                "Low",
                f"The email contains the phrase '{keyword}'."
            )

    # 2. Email address extraction
    email_addresses = re.findall(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        email_text
    )

    unique_emails = list(dict.fromkeys(email_addresses))

    # 3. Basic sender address inspection
    if unique_emails:

        sender = unique_emails[0]
        sender_domain = sender.split("@")[-1].lower()

        free_email_domains = [
            "gmail.com",
            "yahoo.com",
            "outlook.com",
            "hotmail.com"
        ]

        if sender_domain in free_email_domains:
            add_finding(
                "Free email provider detected",
                "Low",
                "The detected email address uses a common free email provider. "
                "This alone does not indicate phishing."
            )

        if sender_domain.count(".") > 2:
            add_finding(
                "Unusual sender domain structure",
                "Medium",
                "The detected sender domain contains several subdomain labels."
            )

    # 4. URL extraction
    urls = re.findall(
        r"https?://[^\s<>\"']+",
        email_text,
        re.IGNORECASE
    )

    unique_urls = list(dict.fromkeys(urls))

    for url in unique_urls:

        parsed = urlparse(url)
        hostname = parsed.hostname or ""

        if hostname.startswith("xn--") or ".xn--" in hostname:
            add_finding(
                "Punycode link detected",
                "Medium",
                "An extracted link uses internationalized domain encoding."
            )

        if parsed.scheme.lower() == "http":
            add_finding(
                "Unencrypted HTTP link",
                "Low",
                "An extracted link uses HTTP instead of HTTPS."
            )

    # 5. Risk calculation
    risk_result = calculate_risk(findings)

    return {
        "email_text": email_text,
        "email_addresses": unique_emails,
        "urls": unique_urls,
        "findings": findings,
        "total_findings": len(findings),
        "risk_score": risk_result["risk_score"],
        "risk_level": risk_result["risk_level"],
        "scoring_details": risk_result["scoring_details"]
    }
