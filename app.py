
import os
import ipaddress

from flask import Flask, render_template, request
from flask_wtf.csrf import CSRFProtect

from analyzers.url_analyzer import analyze_url
from analyzers.email_analyzer import analyze_email
from extractors.ioc_extractor import extract_iocs
from intelligence.virustotal import get_report
from database.db import save_analysis, get_db_connection, init_db


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

# Secret key must be provided through an environment variable.
app.config["SECRET_KEY"] = os.environ.get("FLASK_SECRET_KEY")

if not app.config["SECRET_KEY"]:
    raise RuntimeError(
        "FLASK_SECRET_KEY environment variable is not set."
    )

# Request size limit: 64 KB
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024

# Enable CSRF protection for POST requests
csrf = CSRFProtect(app)

# Initialize database tables when the application starts
init_db()


# --------------------------------------------------
# SECURITY RESPONSE HEADERS
# --------------------------------------------------

@app.after_request
def add_security_headers(response):

    response.headers["X-Content-Type-Options"] = "nosniff"

    response.headers["X-Frame-Options"] = "DENY"

    response.headers["Referrer-Policy"] = (
        "strict-origin-when-cross-origin"
    )

    response.headers["Permissions-Policy"] = (
        "camera=(), microphone=(), geolocation=()"
    )

    return response


# --------------------------------------------------
# ERROR HANDLERS
# --------------------------------------------------

@app.errorhandler(413)
def request_too_large(error):

    return (
        "Request too large. Maximum allowed size is 64 KB.",
        413
    )


# --------------------------------------------------
# SOC DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
def dashboard():

    connection = get_db_connection()

    try:

        total_investigations = connection.execute(
            "SELECT COUNT(*) FROM analyses"
        ).fetchone()[0]

        high_risk = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE risk_level = 'High Risk'"
        ).fetchone()[0]

        medium_risk = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE risk_level = 'Medium Risk'"
        ).fetchone()[0]

        low_risk = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE risk_level = 'Low Risk'"
        ).fetchone()[0]

        url_count = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE analysis_type = 'URL Analysis'"
        ).fetchone()[0]

        email_count = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE analysis_type = 'Email Analysis'"
        ).fetchone()[0]

        ioc_count = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE analysis_type = 'IOC Extraction'"
        ).fetchone()[0]

        virustotal_count = connection.execute(
            "SELECT COUNT(*) FROM analyses WHERE analysis_type = 'VirusTotal'"
        ).fetchone()[0]

        recent_records = connection.execute(
            """
            SELECT id, analysis_type, submitted_data,
                   risk_score, risk_level, created_at
            FROM analyses
            ORDER BY id DESC
            LIMIT 5
            """
        ).fetchall()

    finally:
        connection.close()

    return render_template(
        "dashboard.html",
        total_investigations=total_investigations,
        high_risk=high_risk,
        medium_risk=medium_risk,
        low_risk=low_risk,
        url_count=url_count,
        email_count=email_count,
        ioc_count=ioc_count,
        virustotal_count=virustotal_count,
        recent_records=recent_records
    )


# --------------------------------------------------
# URL ANALYZER
# --------------------------------------------------

@app.route("/", methods=["GET", "POST"])
def home():

    result = None
    submitted_url = ""

    if request.method == "POST":

        submitted_url = request.form.get("url", "").strip()

        if len(submitted_url) > 2048:
            return (
                "URL is too long. Maximum allowed length is 2048 characters.",
                400
            )

        result = analyze_url(submitted_url)

        if "error" not in result:

            save_analysis(
                analysis_type="URL Analysis",
                submitted_data=submitted_url,
                risk_score=result["risk_score"],
                risk_level=result["risk_level"],
                findings=result["findings"]
            )

    return render_template(
        "index.html",
        result=result,
        submitted_url=submitted_url
    )


# --------------------------------------------------
# EMAIL ANALYZER
# --------------------------------------------------

@app.route("/email", methods=["GET", "POST"])
def email_analysis():

    result = None
    submitted_email = ""

    if request.method == "POST":

        submitted_email = request.form.get("email_text", "")

        if len(submitted_email) > 10000:
            return (
                "Email content is too long. Maximum allowed length is 10000 characters.",
                400
            )

        result = analyze_email(submitted_email)

        if "error" not in result:

            email_summary = (
                "Email investigation | Addresses: "
                + (", ".join(result["email_addresses"]) or "None")
                + " | URLs: "
                + (", ".join(result["urls"]) or "None")
            )

            save_analysis(
                analysis_type="Email Analysis",
                submitted_data=email_summary,
                risk_score=result["risk_score"],
                risk_level=result["risk_level"],
                findings=result["findings"]
            )

    return render_template(
        "email.html",
        result=result,
        submitted_email=submitted_email
    )


# --------------------------------------------------
# IOC EXTRACTOR
# --------------------------------------------------

@app.route("/ioc", methods=["GET", "POST"])
def ioc_analysis():

    result = None
    submitted_text = ""
    total_iocs = 0

    categories = [
        ("IP Addresses", "ip_addresses"),
        ("Domains", "domains"),
        ("URLs", "urls"),
        ("Email Addresses", "email_addresses"),
        ("MD5 Hashes", "md5_hashes"),
        ("SHA-1 Hashes", "sha1_hashes"),
        ("SHA-256 Hashes", "sha256_hashes")
    ]

    if request.method == "POST":

        submitted_text = request.form.get("ioc_text", "")

        if len(submitted_text) > 10000:
            return (
                "IOC input is too long. Maximum allowed length is 10000 characters.",
                400
            )

        result = extract_iocs(submitted_text)

        if "error" not in result:

            total_iocs = sum(
                len(result[key]) for _, key in categories
            )

            # Store extracted indicators, not original submitted text.
            ioc_summary_parts = []

            for label, key in categories:

                if result[key]:

                    ioc_summary_parts.append(
                        f"{label}: {', '.join(result[key])}"
                    )

            ioc_summary = " | ".join(ioc_summary_parts)

            save_analysis(
                analysis_type="IOC Extraction",
                submitted_data=ioc_summary,
                risk_score=0,
                risk_level="Not calculated",
                findings=result
            )

    return render_template(
        "ioc.html",
        result=result,
        submitted_text=submitted_text,
        total_iocs=total_iocs,
        categories=categories
    )


# --------------------------------------------------
# VIRUSTOTAL LOOKUP
# --------------------------------------------------

@app.route("/virustotal", methods=["GET", "POST"])
def virustotal_lookup():

    result = None

    if request.method == "POST":

        indicator_type = request.form.get("indicator_type", "")
        indicator = request.form.get("indicator", "").strip()

        allowed_types = {"ip", "domain", "url", "hash"}

        if indicator_type not in allowed_types:
            return "Invalid indicator type.", 400

        if len(indicator) > 2048:
            return (
                "Indicator is too long. Maximum allowed length is 2048 characters.",
                400
            )

        # Prevent private and non-public IP addresses
        # from being sent to VirusTotal.
        if indicator_type == "ip":

            try:
                ip_address = ipaddress.ip_address(indicator)

                if not ip_address.is_global:
                    result = {
                        "error": (
                            "VirusTotal lookup blocked: "
                            "Private or non-public IP addresses "
                            "are not sent to external services."
                        )
                    }

                    return render_template(
                        "virustotal.html",
                        result=result
                    )

            except ValueError:
                return "Invalid IP address.", 400

        result = get_report(indicator_type, indicator)

        if "error" not in result:

            save_analysis(
                analysis_type="VirusTotal",
                submitted_data=f"{indicator_type}: {indicator}",
                risk_score=0,
                risk_level="Not calculated",
                findings=result
            )

    return render_template(
        "virustotal.html",
        result=result
    )


# --------------------------------------------------
# INVESTIGATION HISTORY
# --------------------------------------------------

@app.route("/history")
def investigation_history():

    connection = get_db_connection()

    try:

        records = connection.execute(
            """
            SELECT id, analysis_type, submitted_data,
                   risk_score, risk_level, created_at
            FROM analyses
            ORDER BY id DESC
            """
        ).fetchall()

    finally:
        connection.close()

    return render_template(
        "history.html",
        records=records
    )


# --------------------------------------------------
# APPLICATION START
# --------------------------------------------------

if __name__ == "__main__":

    app.run(debug=False)
