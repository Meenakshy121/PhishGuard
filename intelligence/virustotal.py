
import os
import re
import base64
import ipaddress
from urllib.parse import urlsplit

import requests


VT_BASE_URL = "https://www.virustotal.com/api/v3"


def get_api_key():
    return os.getenv("VT_API_KEY")


def get_headers():

    api_key = get_api_key()

    if not api_key:
        raise ValueError(
            "VirusTotal API key not found. "
            "Set the VT_API_KEY environment variable."
        )

    return {
        "x-apikey": api_key,
        "Accept": "application/json"
    }


def is_valid_domain(domain):

    if not isinstance(domain, str):
        return False

    if len(domain) > 253:
        return False

    domain_pattern = (
        r"^(?=.{1,253}$)"
        r"(?:[A-Za-z0-9]"
        r"(?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+"
        r"[A-Za-z]{2,63}$"
    )

    return bool(re.fullmatch(domain_pattern, domain))


def get_report(indicator_type, indicator):

    endpoints = {
        "url": "urls",
        "domain": "domains",
        "ip": "ip_addresses",
        "hash": "files"
    }

    if indicator_type not in endpoints:
        return {"error": "Unsupported indicator type."}

    if not isinstance(indicator, str) or not indicator.strip():
        return {"error": "Please provide a valid indicator."}

    original_indicator = indicator.strip()

    if len(original_indicator) > 2048:
        return {"error": "Indicator is too long."}

    resource_id = original_indicator

    # Validate and encode URL
    if indicator_type == "url":

        try:
            parsed = urlsplit(original_indicator)

            if (
                parsed.scheme.lower() not in ["http", "https"]
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or any(char.isspace() for char in original_indicator)
            ):
                return {"error": "Invalid URL."}

            # Validate port syntax if a port is supplied
            _ = parsed.port

        except ValueError:
            return {"error": "Invalid URL."}

        resource_id = base64.urlsafe_b64encode(
            original_indicator.encode("utf-8")
        ).decode("utf-8").rstrip("=")

    # Validate IP address
    elif indicator_type == "ip":

        try:
            resource_id = str(ipaddress.ip_address(original_indicator))
        except ValueError:
            return {"error": "Invalid IP address."}

    # Validate domain
    elif indicator_type == "domain":

        if not is_valid_domain(original_indicator):
            return {"error": "Invalid domain name."}

        resource_id = original_indicator.lower()

    # Validate MD5, SHA-1 and SHA-256 hashes
    elif indicator_type == "hash":

        if (
            len(original_indicator) not in [32, 40, 64]
            or not re.fullmatch(r"[0-9a-fA-F]+", original_indicator)
        ):
            return {"error": "Invalid MD5, SHA-1 or SHA-256 hash."}

        resource_id = original_indicator.lower()

    endpoint = endpoints[indicator_type]

    api_url = f"{VT_BASE_URL}/{endpoint}/{resource_id}"

    try:

        response = requests.get(
            api_url,
            headers=get_headers(),
            timeout=15
        )

        if response.status_code == 404:
            return {"error": "No existing VirusTotal report found."}

        if response.status_code == 401:
            return {"error": "Invalid VirusTotal API key."}

        if response.status_code == 403:
            return {"error": "API access denied. Check your API permissions."}

        if response.status_code == 429:
            return {"error": "VirusTotal API rate limit reached."}

        response.raise_for_status()

        data = response.json()

        if not isinstance(data, dict):
            return {"error": "Unexpected VirusTotal API response."}

        attributes = data.get("data", {}).get("attributes", {})

        if not isinstance(attributes, dict):
            return {"error": "Invalid VirusTotal report format."}

        stats = attributes.get("last_analysis_stats", {})

        if not isinstance(stats, dict):
            stats = {}

        return {
            "indicator": original_indicator,
            "indicator_type": indicator_type,
            "reputation": attributes.get("reputation"),
            "analysis_stats": stats,
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "undetected": stats.get("undetected", 0),
            "harmless": stats.get("harmless", 0),
            "status": "Report retrieved successfully"
        }

    except requests.exceptions.Timeout:
        return {"error": "VirusTotal request timed out."}

    except requests.exceptions.ConnectionError:
        return {"error": "Could not connect to VirusTotal."}

    except requests.exceptions.RequestException:
        return {"error": "VirusTotal API request failed."}

    except ValueError as error:
        return {"error": str(error)}