
import re
import ipaddress


MAX_INPUT_LENGTH = 10000

EMAIL_PATTERN = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)

URL_PATTERN = re.compile(
    r"https?://[^\s<>\"']+",
    re.IGNORECASE
)

DOMAIN_PATTERN = re.compile(
    r"(?<![@\w.-])"
    r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+"
    r"[a-zA-Z]{2,63}"
    r"(?![\w.-])"
)

TRAILING_URL_PUNCTUATION = ".,!?;:)]}"


def normalize_defanged_text(text):
    """Normalize common defanged indicators for extraction."""
    text = re.sub(r"hxxps", "https", text, flags=re.IGNORECASE)
    text = re.sub(r"hxxp", "http", text, flags=re.IGNORECASE)
    text = re.sub(r"\[\.\]|\(\.\)|\{\.\}", ".", text)
    text = re.sub(r"\[:\]|\(:\)", ":", text)

    return text


def classify_ip(address):
    """Classify an IP address without discarding private or reserved IPs."""
    ip = ipaddress.ip_address(address)

    if ip.is_loopback:
        return "Loopback"
    if ip.is_private:
        return "Private"
    if ip.is_reserved:
        return "Reserved"
    if ip.is_link_local:
        return "Link-local"
    if ip.is_multicast:
        return "Multicast"
    if ip.is_global:
        return "Public"

    return "Other"


def is_valid_domain(domain):
    """Validate a domain name using IDNA and label rules."""
    if not isinstance(domain, str) or not domain:
        return False

    if len(domain) > 253:
        return False

    try:
        ascii_domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    labels = ascii_domain.rstrip(".").split(".")

    if len(labels) < 2:
        return False

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?",
                label
            )
        ):
            return False

    return True


def extract_iocs(text):

    if not isinstance(text, str) or not text.strip():
        return {"error": "Please enter text to extract IOCs."}

    if len(text) > MAX_INPUT_LENGTH:
        return {
            "error": f"Input exceeds the maximum allowed length of "
                     f"{MAX_INPUT_LENGTH} characters."
        }

    normalized_text = normalize_defanged_text(text)

    # 1. Extract and validate IPv4 addresses.
    ip_candidates = re.findall(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
        normalized_text
    )

    valid_ips = []

    for candidate in ip_candidates:
        try:
            ipaddress.IPv4Address(candidate)

            if candidate not in valid_ips:
                valid_ips.append(candidate)

        except ipaddress.AddressValueError:
            continue

    ip_classifications = [
        {
            "ip": address,
            "classification": classify_ip(address)
        }
        for address in valid_ips
    ]

    # 2. Extract email addresses.
    emails = EMAIL_PATTERN.findall(normalized_text)
    emails = list(dict.fromkeys(emails))

    # 3. Extract URLs and remove trailing punctuation.
    extracted_urls = URL_PATTERN.findall(normalized_text)

    urls = []

    for url in extracted_urls:
        url = url.rstrip(TRAILING_URL_PUNCTUATION)

        if url and url not in urls:
            urls.append(url)

    # 4. Extract domains.
    domain_candidates = DOMAIN_PATTERN.findall(normalized_text)

    domains = []

    for domain in domain_candidates:
        domain = domain.lower().rstrip(".")

        if not is_valid_domain(domain):
            continue

        # Avoid extracting IP addresses as domains.
        try:
            ipaddress.ip_address(domain)
            continue
        except ValueError:
            pass

        if domain not in domains:
            domains.append(domain)

    # 5. Extract MD5 hashes.
    md5_hashes = re.findall(
        r"(?i)(?<![a-f0-9])[a-f0-9]{32}(?![a-f0-9])",
        normalized_text
    )

    # 6. Extract SHA-1 hashes.
    sha1_hashes = re.findall(
        r"(?i)(?<![a-f0-9])[a-f0-9]{40}(?![a-f0-9])",
        normalized_text
    )

    # 7. Extract SHA-256 hashes.
    sha256_hashes = re.findall(
        r"(?i)(?<![a-f0-9])[a-f0-9]{64}(?![a-f0-9])",
        normalized_text
    )

    return {
        "ip_addresses": valid_ips,
        "ip_classifications": ip_classifications,
        "domains": domains,
        "urls": urls,
        "email_addresses": emails,
        "md5_hashes": list(dict.fromkeys(md5_hashes)),
        "sha1_hashes": list(dict.fromkeys(sha1_hashes)),
        "sha256_hashes": list(dict.fromkeys(sha256_hashes))
    }
