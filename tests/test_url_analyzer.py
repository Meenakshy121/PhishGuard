
from analyzers.url_analyzer import analyze_url


test_urls = [
    "https://example.com",
    "http://192.168.1.10/login",
    "https://bit.ly/example",
    "http://example.com/verify-account",
    "https://paypal.com.example.org/login",
    "https://login.security.example.com",
    "https://example.com@evil.example.org",
    "https://xn--pple-43d.com"
]


for url in test_urls:

    print("\n" + "=" * 60)
    print("PHISHGUARD URL ANALYSIS")
    print("=" * 60)

    result = analyze_url(url)

    if "error" in result:
        print("Error:", result["error"])
        continue

    print("URL:", result["url"])
    print("Domain:", result["domain"])

    print("\nTotal Findings:", result["total_findings"])

    for finding in result["findings"]:

        print("\nIndicator:", finding["indicator"])
        print("Severity:", finding["severity"])
        print("Explanation:", finding["explanation"])

    print("\nRISK ASSESSMENT")
    print("------------------------------")

    print("Risk Score:", result["risk_score"], "/ 100")
    print("Risk Level:", result["risk_level"])

    print("\nScoring Details:")

    for item in result["scoring_details"]:

        print(
            item["indicator"],
            "|",
            item["points"],
            "points"
        )
