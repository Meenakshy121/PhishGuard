
from unittest.mock import Mock, patch

import pytest

from intelligence.virustotal import get_report


def mock_success_response(stats=None, reputation=10):
    response = Mock()
    response.status_code = 200
    response.json.return_value = {
        "data": {
            "attributes": {
                "reputation": reputation,
                "last_analysis_stats": stats if stats is not None else {
                    "malicious": 2,
                    "suspicious": 1,
                    "undetected": 5,
                    "harmless": 10,
                },
            }
        }
    }
    return response


def valid_stats():
    return {
        "malicious": 2,
        "suspicious": 1,
        "undetected": 5,
        "harmless": 10,
    }


def test_invalid_indicator_type():
    result = get_report("invalid", "example.com")
    assert "error" in result


def test_empty_indicator():
    result = get_report("domain", "")
    assert "error" in result


def test_invalid_ip_address():
    result = get_report("ip", "999.999.999.999")
    assert "error" in result


def test_invalid_domain():
    result = get_report("domain", "invalid_domain")
    assert "error" in result


def test_invalid_hash():
    result = get_report("hash", "not-a-valid-hash")
    assert "error" in result


def test_missing_api_key():
    with patch(
        "intelligence.virustotal.get_api_key",
        return_value=None,
    ):
        result = get_report("domain", "example.com")

    assert "error" in result
    assert "API key not found" in result["error"]


@patch("intelligence.virustotal.requests.get")
def test_successful_domain_lookup(mock_get):
    mock_get.return_value = mock_success_response()

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("domain", "example.com")

    assert result["indicator"] == "example.com"
    assert result["reputation"] == "Malicious"
    assert result["analysis_stats"]["malicious"] == 2
    assert result["analysis_stats"]["suspicious"] == 1
    assert result["status"] == "Success"


@patch("intelligence.virustotal.requests.get")
def test_url_lookup_preserves_original_url(mock_get):
    mock_get.return_value = mock_success_response(
        stats={
            "malicious": 0,
            "suspicious": 0,
            "undetected": 5,
            "harmless": 10,
        },
        reputation=0,
    )

    original_url = "https://example.com/login"

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("url", original_url)

    assert result["indicator"] == original_url
    assert result["type"] == "url"
    assert result["reputation"] == "No malicious detections reported"

    called_url = mock_get.call_args[0][0]
    assert "/urls/" in called_url


@patch("intelligence.virustotal.requests.get")
def test_virus_total_not_found(mock_get):
    mock_response = Mock()
    mock_response.status_code = 404
    mock_get.return_value = mock_response

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("domain", "example.com")

    assert "error" in result
    assert "No VirusTotal report found" in result["error"]


@patch("intelligence.virustotal.requests.get")
def test_malformed_response_rejected(mock_get):
    response = Mock()
    response.status_code = 200
    response.json.return_value = {"data": []}
    mock_get.return_value = response

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("domain", "example.com")

    assert "error" in result


@patch("intelligence.virustotal.requests.get")
def test_missing_analysis_statistics_rejected(mock_get):
    mock_get.return_value = mock_success_response(stats={})

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("domain", "example.com")

    assert "error" in result
    assert "statistics" in result["error"]


@patch("intelligence.virustotal.requests.get")
def test_invalid_analysis_statistics_rejected(mock_get):
    mock_get.return_value = mock_success_response(
        stats={
            "malicious": -1,
            "suspicious": 0,
            "undetected": 5,
            "harmless": 10,
        }
    )

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("domain", "example.com")

    assert "error" in result


@patch("intelligence.virustotal.requests.get")
def test_rate_limit_response(mock_get):
    response = Mock()
    response.status_code = 429
    mock_get.return_value = response

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("domain", "example.com")

    assert "error" in result
    assert "rate limit" in result["error"].lower()


@patch("intelligence.virustotal.requests.get")
def test_timeout_response(mock_get):
    import requests

    mock_get.side_effect = requests.exceptions.Timeout

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"},
    ):
        result = get_report("domain", "example.com")

    assert "error" in result
    assert "timed out" in result["error"].lower()
