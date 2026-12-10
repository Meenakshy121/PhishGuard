
from extractors.ioc_extractor import extract_iocs


sample_text = """
Suspicious activity detected in the network.

Source IP: 192.168.1.100
Destination IP: 45.33.32.156

Suspicious domain: malicious-example.com

Email: security@example.com

URL: http://malicious-example.com/login

MD5: d41d8cd98f00b204e9800998ecf8427e

SHA1: da39a3ee5e6b4b0d3255bfef95601890afd80709

SHA256: e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
"""


result = extract_iocs(sample_text)

print("=" * 60)
print("PHISHGUARD IOC EXTRACTOR")
print("=" * 60)


if "error" in result:

    print("Error:", result["error"])

else:

    categories = [
        ("IP ADDRESSES", "ip_addresses"),
        ("DOMAINS", "domains"),
        ("URLS", "urls"),
        ("EMAIL ADDRESSES", "email_addresses"),
        ("MD5 HASHES", "md5_hashes"),
        ("SHA1 HASHES", "sha1_hashes"),
        ("SHA256 HASHES", "sha256_hashes")
    ]

    for title, key in categories:

        print(f"\n{title}")
        print("-" * 40)

        if result[key]:

            for item in result[key]:
                print(item)

        else:

            print("No indicators found.")

    total = sum(len(result[key]) for _, key in categories)

    print("\n" + "=" * 60)
    print("TOTAL INDICATORS EXTRACTED:", total)
    print("=" * 60)
