
import re
from email.utils import getaddresses
from urllib.parse import urlsplit

from detection.risk_scoring import calculate_risk
from analyzers.url_analyzer import analyze_url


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

FREE_EMAIL_DOMAINS = {
    "gmail.com",
    "yahoo.com",
    "outlook.com",
    "hotmail.com"
}

EMAIL_REGEX = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

URL_REGEX = re.compile(
    r"https?://[^\s<>\"']+",
    re.IGNORECASE
)

TRAILING_URL_PUNCTUATION = ".,!?;:)]}"


def extract_header_address(header_value):
    """Extract the first valid email address from a header value."""
    if not header_value:
        return None

    addresses = getaddresses([header_value])

    for _, address in addresses:
        if EMAIL_REGEX.fullmatch(address):
            return address

    return None


def get_domain(address):
    """Return the normalized domain from an email address."""
    if not address or "@" not in address:
        return None

    return address.rsplit("@", 1)[1].lower().rstrip(".")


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

    # 1. Separate email headers from the message body.
    header_block = re.split(
        r"\r?\n\r?\n",
        email_text,
        maxsplit=1
    )[0]

    from_header = re.search(
        r"(?im)^From\s*:\s*(.+)$",
        header_block
    )

    reply_to_header = re.search(
        r"(?im)^Reply-To\s*:\s*(.+)$",
        header_block
    )

    sender = None
    reply_to = None

    if from_header:
        sender = extract_header_address(from_header.group(1))

    if reply_to_header:
        reply_to = extract_header_address(reply_to_header.group(1))

    # 2. Extract all email addresses from the complete message.
    email_addresses = EMAIL_REGEX.findall(email_text)
    unique_emails = list(dict.fromkeys(email_addresses))

    # 3. Inspect the actual From header.
    if sender:
        sender_domain = get_domain(sender)

        if sender_domain in FREE_EMAIL_DOMAINS:
            add_finding(
                "Free email provider detected",
                "Low",
                "The sender uses a common free email provider. "
                "This alone does not indicate phishing."
            )

        if sender_domain and sender_domain.count(".") > 2:
            add_finding(
                "Unusual sender domain structure",
                "Medium",
                "The sender domain contains several subdomain labels."
            )

    elif from_header:
        add_finding(
            "Invalid or unrecognized From header",
            "Medium",
            "The From header does not contain a recognizable email address."
        )

    # 4. Check for a Reply-To and From domain mismatch.
    if sender and reply_to:
        sender_domain = get_domain(sender)
        reply_to_domain = get_domain(reply_to)

        if sender_domain != reply_to_domain:
            add_finding(
                "Reply-To domain mismatch",
                "Medium",
                "The Reply-To address uses a different domain from "
                "the From address. Replies may go to another destination."
            )

    # 5. Suspicious keyword detection.
    email_lower = email_text.lower()

    for keyword in SUSPICIOUS_KEYWORDS:
        if keyword in email_lower:
            add_finding(
                f"Suspicious keyword: {keyword}",
                "Low",
                f"The email contains the phrase '{keyword}'."
            )

    # 6. Extract URLs and remove trailing punctuation.
    extracted_urls = URL_REGEX.findall(email_text)

    cleaned_urls = []

    for url in extracted_urls:
        cleaned_url = url.rstrip(TRAILING_URL_PUNCTUATION)

        if cleaned_url:
            cleaned_urls.append(cleaned_url)

    unique_urls = list(dict.fromkeys(cleaned_urls))

    # 7. Analyze extracted links using the existing URL Analyzer.
    for url in unique_urls:

        parsed = urlsplit(url)
        hostname = parsed.hostname or ""

        # Preserve the existing email-specific findings.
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

        # Reuse the URL Analyzer's existing detection rules.
        url_result = analyze_url(url)

        if isinstance(url_result, dict) and "error" not in url_result:

            for url_finding in url_result.get("findings", []):

                add_finding(
                    f"URL analysis: {url_finding.get('indicator', 'Suspicious URL indicator')}",
                    url_finding.get("severity", "Low"),
                    f"Link {url}: {url_finding.get('explanation', 'Suspicious URL characteristic detected.')}"
                )

    # 8. Calculate the overall email risk.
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
