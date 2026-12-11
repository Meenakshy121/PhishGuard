
from extractors.ioc_extractor import extract_iocs


def test_ipv4_address_extraction():
    text = "Source IP: 192.168.1.100 Destination IP: 45.33.32.156"

    result = extract_iocs(text)

    assert "192.168.1.100" in result["ip_addresses"]
    assert "45.33.32.156" in result["ip_addresses"]


def test_invalid_ip_addresses_are_ignored():
    text = "Invalid IP: 999.999.999.999"

    result = extract_iocs(text)

    assert result["ip_addresses"] == []


def test_domain_extraction():
    text = "Suspicious domain: malicious-example.com"

    result = extract_iocs(text)

    assert "malicious-example.com" in result["domains"]


def test_url_extraction():
    text = "Visit http://malicious-example.com/login"

    result = extract_iocs(text)

    assert "http://malicious-example.com/login" in result["urls"]


def test_email_extraction():
    text = "Contact security@example.com"

    result = extract_iocs(text)

    assert "security@example.com" in result["email_addresses"]


def test_md5_hash_extraction():
    text = "MD5: d41d8cd98f00b204e9800998ecf8427e"

    result = extract_iocs(text)

    assert "d41d8cd98f00b204e9800998ecf8427e" in result["md5_hashes"]


def test_sha1_hash_extraction():
    text = "SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709"

    result = extract_iocs(text)

    assert "da39a3ee5e6b4b0d3255bfef95601890afd80709" in result["sha1_hashes"]


def test_sha256_hash_extraction():
    text = "SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    result = extract_iocs(text)

    assert (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        in result["sha256_hashes"]
    )


def test_duplicate_email_addresses_are_removed():
    text = "security@example.com security@example.com"

    result = extract_iocs(text)

    assert result["email_addresses"].count("security@example.com") == 1


def test_duplicate_ip_addresses_are_removed():
    text = "192.168.1.100 192.168.1.100"

    result = extract_iocs(text)

    assert result["ip_addresses"].count("192.168.1.100") == 1


def test_empty_input():
    result = extract_iocs("")

    assert "error" in result


def test_invalid_input():
    result = extract_iocs(None)

    assert "error" in result
