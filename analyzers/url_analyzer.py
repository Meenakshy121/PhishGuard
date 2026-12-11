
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

# These words are weak indicators individually.
# Multiple indicators together deserve further investigation.
SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "account",
    "password",
    "update",
    "secure",
    "banking"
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
        port = parsed.port

        if not hostname:
            return {"error": "Invalid URL hostname."}

    except ValueError:
        return {"error": "Invalid URL format or port."}

    domain = hostname.lower().rstrip(".")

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
            "The URL uses an IP address instead of a domain name. "
            "This can occur in suspicious links and requires investigation."
        )

    # 2. URL shortener detection

    if any(
        domain == shortener or domain.endswith("." + shortener)
        for shortener in URL_SHORTENERS
    ):
        add_finding(
            "URL shortener detected",
            "Medium",
            "The URL uses a shortening service that hides the final destination."
        )

    # 3. HTTP connection detection

    if parsed.scheme.lower() == "http":
        add_finding(
            "Unencrypted HTTP connection",
            "Low",
            "The URL uses HTTP instead of HTTPS. "
            "The connection does not provide HTTPS transport encryption."
        )

    # 4. Suspicious keyword combination detection
    # A single word such as 'secure' or 'login' is not enough
    # to classify a URL as suspicious.

    hostname_keywords = set(
        re.findall(r"[a-z0-9]+", domain)
    )

    matched_keywords = sorted(
        hostname_keywords.intersection(SUSPICIOUS_KEYWORDS)
    )

    if len(matched_keywords) >= 2:
        keyword_list = ", ".join(matched_keywords)

        add_finding(
            "Multiple suspicious keywords in hostname",
            "Medium",
            "The hostname contains multiple security-related words: "
            f"{keyword_list}. This combination requires further review."
        )

    # 5. URL encoding detection

    if re.search(r"%[0-9a-fA-F]{2}", url):
        if unquote(url) != url:
            add_finding(
                "URL encoding detected",
                "Low",
                "The URL contains encoded characters. "
                "Encoded content may require further inspection."
            )

    # 6. Unusual port detection

    if port is not None and port not in [80, 443]:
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

    # 8. Excessive subdomain detection

    if not is_ip:
        labels = domain.split(".")

        if len(labels) > 4:
            add_finding(
                "Excessive subdomains",
                "Low",
                "The hostname contains multiple nested subdomains "
                "that may require additional investigation."
            )

    # 9. Punycode detection

    if "xn--" in domain:
        add_finding(
            "Punycode domain detected",
            "Medium",
            "The domain contains internationalized encoding. "
            "Review it for possible character impersonation."
        )

    # 10. Misleading brand-domain detection

    if not is_ip:
        for brand, legitimate_domain in TRUSTED_BRANDS.items():

            brand_pattern = rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])"

            brand_present = re.search(
                brand_pattern,
                domain
            )

            legitimate_host = (
                domain == legitimate_domain
                or domain.endswith("." + legitimate_domain)
            )

            if brand_present and not legitimate_host:
                add_finding(
                    f"Possible misleading {brand} domain",
                    "High",
                    f"The hostname contains the brand name '{brand}' "
                    "but does not belong to its recognized domain."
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
