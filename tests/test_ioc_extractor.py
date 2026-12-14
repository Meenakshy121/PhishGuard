
from extractors.ioc_extractor import extract_iocs


def test_ipv4_address_extraction():
    result = extract_iocs("Suspicious IP: 192.168.1.10")
    assert "192.168.1.10" in result["ip_addresses"]


def test_invalid_ip_addresses_are_ignored():
    result = extract_iocs("999.999.999.999")
    assert result["ip_addresses"] == []


def test_domain_extraction():
    result = extract_iocs("Visit example.com")
    assert "example.com" in result["domains"]


def test_url_extraction():
    result = extract_iocs("Visit https://example.com/login")
    assert "https://example.com/login" in result["urls"]


def test_email_extraction():
    result = extract_iocs("Contact admin@example.com")
    assert "admin@example.com" in result["email_addresses"]


def test_md5_hash_extraction():
    value = "d41d8cd98f00b204e9800998ecf8427e"
    result = extract_iocs(value)
    assert value in result["md5_hashes"]


def test_sha1_hash_extraction():
    value = "a" * 40
    result = extract_iocs(value)
    assert value in result["sha1_hashes"]


def test_sha256_hash_extraction():
    value = "a" * 64
    result = extract_iocs(value)
    assert value in result["sha256_hashes"]


def test_duplicate_email_addresses_are_removed():
    result = extract_iocs(
        "admin@example.com admin@example.com"
    )
    assert result["email_addresses"].count("admin@example.com") == 1


def test_duplicate_ip_addresses_are_removed():
    result = extract_iocs(
        "192.168.1.10 192.168.1.10"
    )
    assert result["ip_addresses"].count("192.168.1.10") == 1


def test_empty_input():
    result = extract_iocs("")
    assert "error" in result


def test_invalid_input():
    result = extract_iocs(None)
    assert "error" in result


def test_defanged_url_extraction():
    result = extract_iocs("Visit hxxps://example[.]com/login")
    assert "https://example.com/login" in result["urls"]


def test_defanged_domain_extraction():
    result = extract_iocs("Suspicious domain: evil[.]example")
    assert "evil.example" in result["domains"]


def test_private_ip_classification():
    result = extract_iocs("Internal IP: 192.168.1.10")
    assert {
        "ip": "192.168.1.10",
        "classification": "Private"
    } in result["ip_classifications"]


def test_public_ip_classification():
    result = extract_iocs("External IP: 8.8.8.8")
    assert {
        "ip": "8.8.8.8",
        "classification": "Public"
    } in result["ip_classifications"]


def test_url_trailing_punctuation_removed():
    result = extract_iocs("Visit https://example.com/login.")
    assert "https://example.com/login" in result["urls"]


def test_input_size_limit():
    result = extract_iocs("A" * 10001)
    assert "error" in result


def test_hash_like_substring_not_extracted():
    result = extract_iocs("0" + "a" * 32 + "f")
    assert result["md5_hashes"] == []