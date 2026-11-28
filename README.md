
# WEBSEC: Web Security Analyzer

A Python-based tool for analyzing web security configurations, including HTTPS redirects, HTTP security headers, and TLS certificates.

Built as a cybersecurity portfolio project to practice Python, networking, web security, and automated testing.

## Features

- URL validation and HTTP response collection
- HTTPS redirect and downgrade detection
- Security header analysis:
  - Strict-Transport-Security (HSTS)
  - Content-Security-Policy (CSP)
  - X-Frame-Options
  - X-Content-Type-Options
  - Referrer-Policy
- TLS certificate verification and expiration checks
- Negotiated TLS version and cipher analysis
- Structured findings with severity, evidence, and recommendations
- Command-line interface with Rich
- Interactive Streamlit dashboard
- JSON report generation and export
- Automated tests using Pytest

## Tech Stack

Python · HTTPX · SSL · Rich · Streamlit · Pytest · Git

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
websec https://example.com
```

Export a JSON report:

```bash
websec https://example.com -o examples/sample-report.json
```

View available arguments:

```bash
websec --help
```

### Streamlit Dashboard

```bash
python3 -m streamlit run src/websec/app.py --server.address 127.0.0.1
```

Open http://localhost:8501 in your browser.

The dashboard provides scan summaries, detailed findings, status filters, and JSON report downloads.

### Python API

```python
from websec.scanner import scan

result = scan("https://example.com")

for finding in result.findings:
    print(finding.check_id, finding.status.value, finding.title)
```

## Running Tests

```bash
python3 -m pytest -v
```

## Limitations

- Security header checks use basic configuration rules.
- TLS analysis reports the protocol and cipher negotiated during a single connection.
- WEBSEC does not replace a comprehensive security assessment.
- Only scan websites you own or are authorized to assess.
- Do not expose the scanner as a public service without additional SSRF safeguards.

## Development Roadmap

- [x] Project setup and security finding models
- [x] HTTP collection and redirect analysis
- [x] HTTP security header analysis
- [x] TLS certificate and encryption analysis
- [x] Unified security scanner
- [x] CLI, JSON reports, and Streamlit dashboard
- [ ] Final testing, documentation, and release

## Status

Core functionality implemented. Final testing and release preparation are in progress.
