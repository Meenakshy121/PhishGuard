
import os
import re
import base64
import ipaddress
from urllib.parse import urlsplit

import requests


VT_BASE_URL = "https://www.virustotal.com/api/v3"

STAT_FIELDS = (
    "malicious",
    "suspicious",
    "undetected",
    "harmless",
)


def get_api_key():
    return os.getenv("VT_API_KEY")


def get_headers():
    api_key = get_api_key()

    if not api_key:
        raise ValueError("VirusTotal API key is not configured.")

    return {
        "x-apikey": api_key,
        "Accept": "application/json",
    }


def is_valid_domain(domain):
    if not isinstance(domain, str) or not domain:
        return False

    if len(domain) > 253:
        return False

    domain = domain.rstrip(".")

    try:
        domain = domain.encode("idna").decode("ascii")
    except UnicodeError:
        return False

    labels = domain.split(".")

    if len(labels) < 2:
        return False

    for label in labels:
        if (
            not label
            or len(label) > 63
            or not re.fullmatch(
                r"[a-zA-Z0-9](?:[a-zA-Z0-9-]*[a-zA-Z0-9])?",
                label,
            )
        ):
            return False

    return True


def validate_analysis_stats(stats):
    if not isinstance(stats, dict):
        return None

    normalized = {}

    for field in STAT_FIELDS:
        value = stats.get(field)

        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or value < 0
        ):
            return None

        normalized[field] = value

    return normalized


def validate_indicator(indicator_type, indicator):
    if not isinstance(indicator, str):
        return False

    indicator = indicator.strip()

    if not indicator or len(indicator) > 2048:
        return False

    if indicator_type == "url":
        try:
            parsed = urlsplit(indicator)

            return (
                parsed.scheme.lower() in ("http", "https")
                and bool(parsed.hostname)
                and parsed.port != 0
            )
        except ValueError:
            return False

    if indicator_type == "domain":
        return is_valid_domain(indicator)

    if indicator_type == "ip":
        try:
            ipaddress.ip_address(indicator)
            return True
        except ValueError:
            return False

    if indicator_type == "hash":
        return bool(
            re.fullmatch(
                r"(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})",
                indicator,
            )
        )

    return False


def get_report(indicator_type, indicator):
    allowed_types = ("url", "domain", "ip", "hash")

    if indicator_type not in allowed_types:
        return {"error": "Unsupported indicator type."}

    if not isinstance(indicator, str):
        return {"error": "Invalid indicator."}

    indicator = indicator.strip()

    if not validate_indicator(indicator_type, indicator):
        return {"error": "Invalid indicator format."}

    # Check the API key separately so its error is not hidden
    # by the request exception handling.
    try:
        headers = get_headers()
    except ValueError:
        return {
            "error": "VirusTotal API key not found. Configure VT_API_KEY."
        }

    if indicator_type == "url":
        url_id = base64.urlsafe_b64encode(
            indicator.encode("utf-8")
        ).decode("utf-8").rstrip("=")

        endpoint = f"{VT_BASE_URL}/urls/{url_id}"

    elif indicator_type == "domain":
        endpoint = f"{VT_BASE_URL}/domains/{indicator}"

    elif indicator_type == "ip":
        endpoint = f"{VT_BASE_URL}/ip_addresses/{indicator}"

    else:
        endpoint = f"{VT_BASE_URL}/files/{indicator}"

    try:
        response = requests.get(
            endpoint,
            headers=headers,
            timeout=15,
        )

        if response.status_code == 404:
            return {"error": "No VirusTotal report found for this indicator."}

        if response.status_code == 401:
            return {"error": "VirusTotal API authentication failed."}

        if response.status_code == 403:
            return {"error": "VirusTotal access is forbidden for this request."}

        if response.status_code == 429:
            return {"error": "VirusTotal API rate limit reached. Try again later."}

        response.raise_for_status()

        try:
            result = response.json()
        except ValueError:
            return {"error": "VirusTotal returned an invalid response."}

        if not isinstance(result, dict):
            return {"error": "VirusTotal returned an unexpected response."}

        data = result.get("data")

        if not isinstance(data, dict):
            return {"error": "VirusTotal report data is missing or invalid."}

        attributes = data.get("attributes")

        if not isinstance(attributes, dict):
            return {"error": "VirusTotal report attributes are missing or invalid."}

        stats = validate_analysis_stats(
            attributes.get("last_analysis_stats")
        )

        if stats is None:
            return {"error": "VirusTotal analysis statistics are missing or invalid."}

        malicious = stats["malicious"]
        suspicious = stats["suspicious"]

        if malicious > 0:
            reputation = "Malicious"
        elif suspicious > 0:
            reputation = "Suspicious"
        else:
            reputation = "No malicious detections reported"

        return {
            "indicator": indicator,
            "type": indicator_type,
            "reputation": reputation,
            "analysis_stats": stats,
            "stats": stats,
            "status": "Success",
        }

    except requests.exceptions.Timeout:
        return {"error": "VirusTotal request timed out. Try again later."}

    except requests.exceptions.ConnectionError:
        return {"error": "Could not connect to VirusTotal."}

    except requests.exceptions.HTTPError:
        return {"error": "VirusTotal request failed."}

    except requests.exceptions.RequestException:
        return {"error": "An error occurred while contacting VirusTotal."}
