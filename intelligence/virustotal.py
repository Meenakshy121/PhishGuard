
import os
import base64
import ipaddress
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

    indicator = indicator.strip()

    # Encode URLs using URL-safe Base64
    if indicator_type == "url":
        indicator = base64.urlsafe_b64encode(
            indicator.encode("utf-8")
        ).decode("utf-8").rstrip("=")

    # Validate IP addresses
    elif indicator_type == "ip":
        try:
            ipaddress.ip_address(indicator)
        except ValueError:
            return {"error": "Invalid IP address."}

    # Basic domain validation
    elif indicator_type == "domain":
        if (
            "://" in indicator
            or "/" in indicator
            or " " in indicator
            or "." not in indicator
        ):
            return {"error": "Please provide a domain without a URL path."}

    # Validate MD5, SHA-1 and SHA-256 hashes
    elif indicator_type == "hash":
        if (
            len(indicator) not in [32, 40, 64]
            or any(char not in "0123456789abcdefABCDEF"
                   for char in indicator)
        ):
            return {"error": "Invalid MD5, SHA-1 or SHA-256 hash."}

    endpoint = endpoints[indicator_type]

    api_url = f"{VT_BASE_URL}/{endpoint}/{indicator}"

    try:

        response = requests.get(
            api_url,
            headers=get_headers(),
            timeout=15
        )

        if response.status_code == 404:
            return {
                "error": "No existing VirusTotal report found."
            }

        if response.status_code == 401:
            return {
                "error": "Invalid VirusTotal API key."
            }

        if response.status_code == 403:
            return {
                "error": "API access denied. Check your API permissions."
            }

        if response.status_code == 429:
            return {
                "error": "VirusTotal API rate limit reached."
            }

        response.raise_for_status()

        data = response.json().get("data", {})
        attributes = data.get("attributes", {})

        stats = attributes.get("last_analysis_stats", {})

        return {
            "indicator": indicator,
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
