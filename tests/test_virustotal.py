
from unittest.mock import Mock, patch

from intelligence.virustotal import get_report


def test_invalid_indicator_type():
    result = get_report("unknown", "example.com")

    assert "error" in result
    assert result["error"] == "Unsupported indicator type."


def test_empty_indicator():
    result = get_report("domain", "")

    assert "error" in result


def test_invalid_ip_address():
    result = get_report("ip", "999.999.999.999")

    assert "error" in result


def test_invalid_domain():
    result = get_report("domain", "not a valid domain")

    assert "error" in result


def test_invalid_hash():
    result = get_report("hash", "invalidhash")

    assert "error" in result


def test_missing_api_key():
    with patch("intelligence.virustotal.get_api_key", return_value=None):
        result = get_report("domain", "example.com")

    assert "error" in result
    assert "API key not found" in result["error"]


@patch("intelligence.virustotal.requests.get")
def test_successful_domain_lookup(mock_get):

    mock_response = Mock()
    mock_response.status_code = 200

    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "reputation": 10,
                "last_analysis_stats": {
                    "malicious": 2,
                    "suspicious": 1,
                    "undetected": 5,
                    "harmless": 10
                }
            }
        }
    }

    mock_get.return_value = mock_response

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"}
    ):
        result = get_report("domain", "example.com")

    assert result["indicator"] == "example.com"
    assert result["reputation"] == 10
    assert result["malicious"] == 2
    assert result["suspicious"] == 1
    assert result["status"] == "Report retrieved successfully"


@patch("intelligence.virustotal.requests.get")
def test_url_lookup_preserves_original_url(mock_get):

    mock_response = Mock()
    mock_response.status_code = 200

    mock_response.json.return_value = {
        "data": {
            "attributes": {
                "reputation": 0,
                "last_analysis_stats": {}
            }
        }
    }

    mock_get.return_value = mock_response

    original_url = "https://example.com/login"

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"}
    ):
        result = get_report("url", original_url)

    assert result["indicator"] == original_url
    assert mock_get.called


@patch("intelligence.virustotal.requests.get")
def test_virus_total_not_found(mock_get):

    mock_response = Mock()
    mock_response.status_code = 404

    mock_get.return_value = mock_response

    with patch(
        "intelligence.virustotal.get_headers",
        return_value={"x-apikey": "test-key"}
    ):
        result = get_report("domain", "example.com")

    assert "error" in result
    assert "No existing VirusTotal report" in result["error"]
