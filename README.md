# WEBSEC — Web Security Analyzer

A Python-based tool for analyzing HTTP security headers,
HTTPS redirects, and TLS configurations through a
command-line interface and interactive dashboard.

## Dashboard

![WEBSEC Dashboard](docs/dashboard.png?v=2)

## Features

- HTTP response and redirect analysis
- HTTPS upgrade and downgrade detection
- Security header analysis:
  - Strict-Transport-Security (HSTS)
  - Content-Security-Policy (CSP)
  - X-Frame-Options
  - X-Content-Type-Options
  - Referrer-Policy
- TLS certificate verification and expiration checks
- Negotiated TLS protocol and cipher analysis
- Security findings with severity, evidence, and recommendations
- Responsive command-line interface
- Interactive dashboard with status filtering
- JSON report export

## Tech Stack

Python · HTTPX · SSL · Certifi · Rich · Streamlit · Pytest

## Installation

Requires Python 3.11 or newer.

```bash
git clone https://github.com/mahikazi/web-security-analyzer.git
cd web-security-analyzer

python3 -m venv .venv
source .venv/bin/activate

python3 -m pip install -e ".[dev]"
```

## Usage

### Command-Line Interface

```bash
websec https://www.wikipedia.org
```

![WEBSEC CLI](docs/cli.png)

Export a JSON report:

```bash
websec https://www.wikipedia.org -o report.json
```

View available arguments:

```bash
websec --help
```

### Dashboard

```bash
python3 -m streamlit run src/websec/app.py
```

Open http://localhost:8501 in your browser.

### Python API

```python
from websec.scanner import scan

result = scan("https://github.com")

for finding in result.findings:
    print(
        finding.check_id,
        finding.status.value,
        finding.title,
    )
```

## Architecture

| Module | Responsibility |
|---|---|
| models.py | Security finding and scan result models |
| http.py | HTTP collection and redirect analysis |
| headers.py | Security header checks |
| tls.py | TLS certificate and connection analysis |
| scanner.py | Scan orchestration |
| reporting.py | Report serialization and export |
| cli.py | Command-line interface |
| app.py | Streamlit dashboard |

## Sample Report

View an example JSON report in
[examples/sample-report.json](examples/sample-report.json).

## Testing

```bash
python3 -m pytest -v
```

The automated test suite covers HTTP collection,
security headers, TLS analysis, error handling,
scanner orchestration, reporting, and CLI behavior.

## Limitations

- Security header analysis uses configuration-based checks.
- TLS analysis reports the protocol and cipher negotiated
  during a single connection.
- Certificate verification uses the Certifi CA bundle.
- Findings reflect the response received at the time of scanning.
- The dashboard is designed for local use.
  Public deployment requires additional SSRF protection.

## Version

v1.0.0
