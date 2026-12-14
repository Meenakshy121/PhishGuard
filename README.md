
# PhishGuard — Phishing Detection and Analysis Tool

**Detect. Analyse. Investigate.**

PhishGuard is a Python-based web application designed to help security analysts identify and investigate potentially suspicious URLs, email content, and Indicators of Compromise (IOCs).

It combines rule-based detection techniques, risk scoring, IOC extraction, and VirusTotal threat intelligence to support basic phishing investigation workflows.

## Project Overview

PhishGuard provides a central interface for analysing suspicious indicators and reviewing previous investigations.

## Features

- **URL Analyzer:** Identifies suspicious URL characteristics, including suspicious keywords, URL shorteners, IP-based URLs, misleading brand domains, and punycode.
- **Email Analyzer:** Extracts email addresses and URLs, identifies suspicious keywords, and checks sender and Reply-To mismatches.
- **IOC Extractor:** Extracts IP addresses, domains, URLs, email addresses, and file hashes from submitted text.
- **Risk Scoring:** Calculates a risk score using rule-based findings and severity levels.
- **VirusTotal Integration:** Retrieves external threat intelligence reports for IP addresses, domains, URLs, and file hashes.
- **Investigation History:** Stores and displays previous analysis records.
- **SOC Dashboard:** Provides a central view of investigation activity.

## Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application logic |
| Flask | Web framework |
| HTML and CSS | User interface |
| JavaScript | Frontend interactions |
| Bootstrap | UI components |
| SQLite | Database |
| VirusTotal API | Threat intelligence |
| Pytest | Automated testing |

## Project Structure

```text
PhishGuard/
├── analyzers/
│   ├── __init__.py
│   ├── email_analyzer.py
│   └── url_analyzer.py
├── database/
│   ├── db.py
│   └── schema.sql
├── detection/
│   └── risk_scoring.py
├── extractors/
│   └── ioc_extractor.py
├── intelligence/
│   └── virustotal.py
├── templates/
│   ├── dashboard.html
│   ├── email.html
│   ├── history.html
│   ├── index.html
│   ├── ioc.html
│   └── virustotal.html
├── tests/
├── screenshots/
│   ├── dashboard.png
│   ├── url-analyzer.png
│   ├── email-analyzer.png
│   ├── email-findings.png
│   ├── ioc-extractor.png
│   ├── virustotal.png
│   └── investigation-history.png
├── app.py
├── requirements.txt
├── requirements-dev.txt
├── .env.example
└── README.md
```

## Installation and Setup

### 1. Clone the repository

```bash
git clone https://github.com/Meenakshy121/PhishGuard.git
cd PhishGuard
```

### 2. Create a virtual environment

```bash
python -m venv .venv
```

### 3. Activate the environment

Windows PowerShell:

```powershell
.\.venv\Scripts\Activate.ps1
```

### 4. Install dependencies

```bash
python -m pip install -r requirements-dev.txt
```

### 5. Configure environment variables

Configure the environment variables directly in your PowerShell terminal:

```powershell
$env:FLASK_SECRET_KEY = "YOUR_SECRET_KEY"
$env:VT_API_KEY = "YOUR_VIRUSTOTAL_API_KEY"
```

Generate a secure Flask secret key using:

```powershell
python -c "import secrets; print(secrets.token_hex(32))"
```

Never publish your actual API key or secret key.

### 6. Run the application

```bash
python app.py
```

Open the application in your browser:

```text
http://127.0.0.1:5000
```

## Running Tests

Run the complete automated test suite:

```bash
python -m pytest -v
```

The current test suite contains **73 tests** covering:

- Database operations
- Email analysis
- IOC extraction
- Risk scoring
- URL analysis
- VirusTotal integration

## VirusTotal Integration

PhishGuard uses the VirusTotal API to retrieve existing threat intelligence reports.

Supported indicators:

- IP addresses
- Domains
- URLs
- File hashes

The application retrieves existing reports; it does not upload files or submit URLs for scanning.

Submitted indicators are sent to VirusTotal for report lookups. Review VirusTotal's data-handling policies before submitting sensitive indicators.

A valid VirusTotal API key is required for live lookups.

## Security Considerations

- Flask secret keys and API keys are configured through environment variables.
- CSRF protection is enabled for application forms.
- Input length limits are applied.
- SQLite queries use parameterized statements.
- Database files, virtual environments, and secret files are excluded from version control.
- Submitted URLs are analysed as text and are not opened by the application.

## Important Disclaimer

PhishGuard uses heuristic, rule-based detection. Its risk scores and findings are intended to support investigation, not replace professional security analysis.

VirusTotal results reflect external intelligence available at lookup time. Zero detections do not guarantee that an indicator is safe.

Use the application only for authorized security testing and investigation.


## Project Screenshots

Explore the PhishGuard interface and its investigation modules.

### 1. SOC Command Centre — Dashboard

![PhishGuard Dashboard](screenshots/dashboard.png)

### 2. Link Forensics — URL Analyzer

![URL Analyzer](screenshots/url-analyzer.png)

### 3. Message Forensics — Email Analyzer

![Email Analyzer](screenshots/email-analyzer.png)

### 4. Email Detection Findings

![Email Detection Findings](screenshots/email-findings.png)

### 5. Threat Intelligence — IOC Extractor

![IOC Extractor](screenshots/ioc-extractor.png)

### 6. Threat Intelligence — VirusTotal

![VirusTotal](screenshots/virustotal.png)

*The EICAR hash shown in the demonstration is an antivirus test-file indicator, not actual malware.*

### 7. Audit Logs — Investigation History

![Investigation History](screenshots/investigation-history.png)
## Project Status

Developed as a hands-on cybersecurity portfolio project to demonstrate phishing analysis, IOC extraction, threat intelligence enrichment, and basic SOC investigation workflows.
