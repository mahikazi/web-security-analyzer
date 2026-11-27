
# WEBSEC: Web Security Analyzer

A Python-based tool for analyzing web security configurations, including HTTPS redirects, HTTP security headers, and TLS certificates.

Built as a cybersecurity portfolio project to practice Python, networking, web security, and automated testing.

## Features

- URL validation and HTTP response collection using HTTPX
- Detection of HTTPS-to-HTTP redirects and missing HTTPS upgrades
- Security header analysis for:
  - Strict-Transport-Security (HSTS)
  - Content-Security-Policy (CSP)
  - X-Frame-Options
  - X-Content-Type-Options
  - Referrer-Policy
- TLS certificate and encryption analysis:
  - Certificate chain and hostname verification
  - Certificate expiration checks
  - Negotiated TLS version detection
  - Negotiated cipher information
- Unified scanner combining HTTP, header, and TLS analysis
- Structured findings with severity, evidence, and recommendations
- Automated tests using Pytest

Security header checks use basic configuration rules and do not replace a full security assessment. TLS analysis reports the protocol and cipher negotiated during a single connection.

## Tech Stack

Python · HTTPX · SSL · Pytest · Git

Planned: Rich, Streamlit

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

```python
from websec.scanner import scan

result = scan("https://example.com")

for finding in result.findings:
    print(finding.check_id, finding.status.value, finding.title)
```

Only scan websites you own or are authorized to assess. Do not expose the scanner as a public service without additional SSRF safeguards.

## Running Tests

```bash
python3 -m pytest -v
```

## Development Roadmap

- [x] Project setup and security finding models
- [x] HTTP collection and redirect analysis
- [x] HTTP security header analysis
- [x] TLS certificate and encryption analysis
- [x] Unified security scanner
- [ ] CLI, JSON reports, and Streamlit dashboard
- [ ] Final testing, documentation, and release

## Status

**In development.**

- The unified security scanner is implemented.
- CLI, reporting, and dashboard development are planned.
