
import re
import ipaddress
from urllib.parse import urlparse, unquote

from detection.risk_scoring import calculate_risk


URL_SHORTENERS = {
    "bit.ly",
    "tinyurl.com",
    "t.co",
    "is.gd",
    "cutt.ly",
    "shorturl.at"
}

TRUSTED_BRANDS = {
    "paypal": "paypal.com",
    "google": "google.com",
    "microsoft": "microsoft.com",
    "amazon": "amazon.com",
    "apple": "apple.com"
}


def analyze_url(url):

    findings = []
    url = url.strip()

    if not url:
        return {"error": "Please enter a URL."}

    if any(char.isspace() for char in url):
        return {"error": "URL must not contain spaces."}

    if not re.match(r"^https?://", url, re.IGNORECASE):
        return {"error": "URL must begin with http:// or https://."}

    try:
        parsed = urlparse(url)
        hostname = parsed.hostname

        if not hostname:
            return {"error": "Invalid URL hostname."}

        port = parsed.port

    except ValueError:
        return {"error": "Invalid URL format or port."}

    domain = hostname.lower()

    def add_finding(indicator, severity, explanation):
        findings.append({
            "indicator": indicator,
            "severity": severity,
            "explanation": explanation
        })

    # 1. IP address detection
    try:
        ipaddress.ip_address(domain)
        is_ip = True
    except ValueError:
        is_ip = False

    if is_ip:
        add_finding(
            "IP address used in URL",
            "High",
            "The URL uses an IP address instead of a domain name."
        )

    # 2. URL shortener detection
    if domain in URL_SHORTENERS:
        add_finding(
            "URL shortener detected",
            "Medium",
            "Shortened URLs can hide their final destination."
        )

    # 3. HTTP detection
    if parsed.scheme.lower() == "http":
        add_finding(
            "Unencrypted HTTP connection",
            "Low",
            "The URL uses HTTP instead of HTTPS."
        )

    # 4. Suspicious keywords
    suspicious_keywords = [
        "login", "verify", "account",
        "password", "update", "secure", "banking"
    ]

    for keyword in suspicious_keywords:
        if keyword in url.lower():
            add_finding(
                f"Suspicious keyword: {keyword}",
                "Low",
                f"The URL contains the keyword '{keyword}'."
            )

    # 5. URL encoding detection
    if re.search(r"%[0-9a-fA-F]{2}", url):
        if unquote(url) != url:
            add_finding(
                "URL encoding detected",
                "Low",
                "The URL contains encoded characters requiring review."
            )

    # 6. Unusual port detection
    if port and port not in [80, 443]:
        add_finding(
            f"Unusual port: {port}",
            "Medium",
            "The URL uses a non-standard web port."
        )

    # 7. @ symbol detection
    if "@" in parsed.netloc:
        add_finding(
            "URL contains @ symbol",
            "Medium",
            "User-information syntax may disguise the actual hostname."
        )

    # 8. Excessive subdomains
    if not is_ip:
        labels = domain.split(".")

        if len(labels) > 3:
            add_finding(
                "Excessive subdomains",
                "Low",
                "The hostname contains more than one subdomain label."
            )

    # 9. Punycode detection
    if "xn--" in domain:
        add_finding(
            "Punycode domain detected",
            "Medium",
            "The domain uses internationalized encoding and needs review."
        )

    # 10. Misleading brand-domain detection
    if not is_ip:
        for brand, legitimate_domain in TRUSTED_BRANDS.items():

            if brand in domain:
                if (
                    domain != legitimate_domain
                    and not domain.endswith("." + legitimate_domain)
                ):
                    add_finding(
                        f"Possible misleading {brand} domain",
                        "High",
                        "A known brand name appears in a hostname "
                        "that does not match its legitimate domain."
                    )

    # 11. Calculate risk score
    risk_result = calculate_risk(findings)

    return {
        "url": url,
        "domain": domain,
        "findings": findings,
        "total_findings": len(findings),
        "risk_score": risk_result["risk_score"],
        "risk_level": risk_result["risk_level"],
        "scoring_details": risk_result["scoring_details"]
    }
