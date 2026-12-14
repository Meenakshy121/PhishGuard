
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

# Known legitimate domains and common country-code variants.
TRUSTED_BRAND_DOMAINS = {
    "paypal": {
        "paypal.com",
        "paypal.co.uk",
        "paypal.co.in"
    },
    "google": {
        "google.com",
        "google.co.in",
        "google.co.uk",
        "google.ca",
        "google.com.au"
    },
    "microsoft": {
        "microsoft.com",
        "microsoft.co.uk",
        "microsoft.co.in"
    },
    "amazon": {
        "amazon.com",
        "amazon.in",
        "amazon.co.uk",
        "amazon.ca",
        "amazon.de"
    },
    "apple": {
        "apple.com",
        "apple.co.uk",
        "apple.com.au"
    }
}

SUSPICIOUS_KEYWORDS = {
    "login",
    "verify",
    "account",
    "password",
    "update",
    "secure",
    "banking"
}

# Common character substitutions used in domain impersonation.
HOMOGLYPH_MAP = str.maketrans({
    "а": "a",
    "е": "e",
    "о": "o",
    "р": "p",
    "с": "c",
    "х": "x",
    "у": "y",
    "і": "i",
    "ј": "j",
    "ԁ": "d",
    "ⅼ": "l"
})


def normalize_obfuscated_ip(hostname):
    """
    Detect standard, decimal and hexadecimal IPv4 representations.
    Returns a normalized IP string or None.
    """

    try:
        return str(ipaddress.ip_address(hostname))
    except ValueError:
        pass

    try:
        if hostname.lower().startswith("0x"):
            number = int(hostname, 16)
        elif hostname.isdigit():
            number = int(hostname)
        else:
            return None

        if 0 <= number <= 4294967295:
            return str(ipaddress.IPv4Address(number))

    except (ValueError, OverflowError):
        pass

    return None


def validate_hostname(hostname):
    """Validate hostname labels and reject malformed hostnames."""

    if not hostname or len(hostname) > 253:
        return False

    hostname = hostname.rstrip(".")

    if not hostname:
        return False

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    if len(ascii_hostname) > 253:
        return False

    labels = ascii_hostname.split(".")

    for label in labels:
        if not label or len(label) > 63:
            return False

        if label.startswith("-") or label.endswith("-"):
            return False

        if not re.fullmatch(r"[a-zA-Z0-9-]+", label):
            return False

    return True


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

    # 1. Hostname validation

    normalized_ip = normalize_obfuscated_ip(domain)

    if not normalized_ip and not validate_hostname(domain):
        return {"error": "Invalid URL hostname."}

    is_ip = normalized_ip is not None

    # 2. IP address detection

    if is_ip:
        add_finding(
            "IP address used in URL",
            "High",
            "The URL uses an IP address instead of a domain name. "
            "This requires investigation."
        )

        if normalized_ip != domain:
            add_finding(
                "Obfuscated IP address",
                "High",
                "The IP address uses a non-standard numeric representation."
            )

    # 3. URL shortener detection

    if any(
        domain == shortener or domain.endswith("." + shortener)
        for shortener in URL_SHORTENERS
    ):
        add_finding(
            "URL shortener detected",
            "Medium",
            "The URL uses a shortening service that hides the final destination."
        )

    # 4. HTTP connection detection

    if parsed.scheme.lower() == "http":
        add_finding(
            "Unencrypted HTTP connection",
            "Low",
            "The URL uses HTTP instead of HTTPS."
        )

    # 5. Suspicious keyword combination detection

    hostname_keywords = set(re.findall(r"[a-z0-9]+", domain))

    matched_keywords = sorted(
        hostname_keywords.intersection(SUSPICIOUS_KEYWORDS)
    )

    if len(matched_keywords) >= 2:
        add_finding(
            "Multiple suspicious keywords in hostname",
            "Medium",
            "The hostname contains multiple security-related words: "
            + ", ".join(matched_keywords)
            + "."
        )

    # 6. URL encoding detection

    if re.search(r"%[0-9a-fA-F]{2}", url):
        if unquote(url) != url:
            add_finding(
                "URL encoding detected",
                "Low",
                "The URL contains encoded characters that may require inspection."
            )

    # 7. Unusual port detection

    if port is not None and port not in [80, 443]:
        add_finding(
            f"Unusual port: {port}",
            "Medium",
            "The URL uses a non-standard web port."
        )

    # 8. User-information syntax detection

    if parsed.username is not None or parsed.password is not None:
        add_finding(
            "URL contains @ symbol",
            "High",
            "Text before the @ symbol may disguise the actual destination hostname."
        )

    # 9. Excessive subdomain detection

    if not is_ip:
        labels = domain.split(".")

        if len(labels) > 4:
            add_finding(
                "Excessive subdomains",
                "Low",
                "The hostname contains multiple nested subdomains."
            )

    # 10. Punycode and Unicode homograph detection

    if "xn--" in domain:
        add_finding(
            "Punycode domain detected",
            "Medium",
            "The domain contains internationalized encoding. "
            "Review it for possible character impersonation."
        )

    translated_domain = domain.translate(HOMOGLYPH_MAP)

    if translated_domain != domain:
        add_finding(
            "Possible Unicode homograph detected",
            "High",
            "The hostname contains characters that resemble ordinary Latin letters."
        )

    # 11. Misleading brand-domain detection

    if not is_ip:
        for brand, legitimate_domains in TRUSTED_BRAND_DOMAINS.items():

            brand_pattern = (
                rf"(?<![a-z0-9]){re.escape(brand)}(?![a-z0-9])"
            )

            brand_present = re.search(brand_pattern, domain)

            legitimate_host = any(
                domain == trusted_domain
                or domain.endswith("." + trusted_domain)
                for trusted_domain in legitimate_domains
            )

            if brand_present and not legitimate_host:
                add_finding(
                    f"Possible misleading {brand} domain",
                    "High",
                    f"The hostname contains the brand name '{brand}' "
                    "but does not belong to a recognized domain."
                )

    # 12. Calculate risk score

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
