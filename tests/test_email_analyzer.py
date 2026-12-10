
from analyzers.email_analyzer import analyze_email


sample_emails = [

    """
    From: security@gmail.com

    Subject: Urgent Account Verification

    Your account suspended due to unusual activity.
    Please verify your account immediately.

    Click here: http://example.com/verify
    """,

    """
    From: support@company.com

    Subject: Meeting Reminder

    Hello,

    This is a reminder about our scheduled team meeting tomorrow.

    Regards,
    Support Team
    """,

    """
    From: admin@example.com

    Subject: Payment Failed

    Your payment failed.
    Confirm your identity immediately.

    Visit https://xn--pple-43d.com/login
    """
]


for number, email in enumerate(sample_emails, start=1):

    print("\n" + "=" * 60)
    print(f"PHISHGUARD EMAIL ANALYSIS - TEST {number}")
    print("=" * 60)

    result = analyze_email(email)

    if "error" in result:
        print("Error:", result["error"])
        continue

    print("\nExtracted Email Addresses:")

    for address in result["email_addresses"]:
        print("-", address)

    print("\nExtracted URLs:")

    for url in result["urls"]:
        print("-", url)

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
