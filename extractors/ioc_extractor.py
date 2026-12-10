
import re
import ipaddress


def extract_iocs(text):

    if not isinstance(text, str) or not text.strip():
        return {"error": "Please enter text to extract IOCs."}

    # 1. Extract IPv4 addresses
    ip_candidates = re.findall(
        r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])",
        text
    )

    valid_ips = []

    for candidate in ip_candidates:
        try:
            ipaddress.IPv4Address(candidate)

            if candidate not in valid_ips:
                valid_ips.append(candidate)

        except ipaddress.AddressValueError:
            continue

    # 2. Extract email addresses
    emails = re.findall(
        r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b",
        text
    )

    emails = list(dict.fromkeys(emails))

    # 3. Extract URLs
    urls = re.findall(
        r"https?://[^\s<>\"']+",
        text,
        re.IGNORECASE
    )

    urls = list(dict.fromkeys(urls))

    # 4. Extract domains
    domain_pattern = (
        r"\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}"
        r"[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b"
    )

    domain_candidates = re.findall(domain_pattern, text)

    domains = []

    for domain in domain_candidates:
        domain = domain.lower()

        # Avoid treating email domains and URL domains as duplicates
        if domain not in domains:
            domains.append(domain)

    # 5. Extract MD5 hashes (32 hexadecimal characters)
    md5_hashes = re.findall(
        r"(?i)(?<![a-f0-9])[a-f0-9]{32}(?![a-f0-9])",
        text
    )

    # 6. Extract SHA-1 hashes (40 hexadecimal characters)
    sha1_hashes = re.findall(
        r"(?i)(?<![a-f0-9])[a-f0-9]{40}(?![a-f0-9])",
        text
    )

    # 7. Extract SHA-256 hashes (64 hexadecimal characters)
    sha256_hashes = re.findall(
        r"(?i)(?<![a-f0-9])[a-f0-9]{64}(?![a-f0-9])",
        text
    )

    return {
        "ip_addresses": valid_ips,
        "domains": domains,
        "urls": urls,
        "email_addresses": emails,
        "md5_hashes": list(dict.fromkeys(md5_hashes)),
        "sha1_hashes": list(dict.fromkeys(sha1_hashes)),
        "sha256_hashes": list(dict.fromkeys(sha256_hashes))
    }
