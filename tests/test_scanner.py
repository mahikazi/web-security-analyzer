
from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

import httpx

from websec.models import Status
from websec.http import HTTPResponse, HTTPResult
from websec.tls import TLSResult
from websec.scanner import scan


def make_http_result():
    return HTTPResult(
        target="http://example.com",
        final_url="https://example.com",
        responses=[
            HTTPResponse(
                "http://example.com",
                301,
                {"location": "https://example.com"},
            ),
            HTTPResponse(
                "https://example.com",
                200,
                {
                    "strict-transport-security": "max-age=31536000",
                    "content-security-policy": "default-src 'self'",
                    "x-frame-options": "DENY",
                    "x-content-type-options": "nosniff",
                    "referrer-policy": "strict-origin-when-cross-origin",
                },
            ),
        ],
    )


def make_tls_result():
    return TLSResult(
        target="https://example.com",
        verified=True,
        expires_at=datetime.now(timezone.utc) + timedelta(days=90),
        protocol="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
    )


def mock_collectors(monkeypatch):
    monkeypatch.setattr(
        "websec.scanner.collect_http",
        lambda url: make_http_result(),
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        lambda url: make_tls_result(),
    )


def test_scan_combines_all_analyzers(monkeypatch):
    mock_collectors(monkeypatch)

    result = scan("http://example.com")

    check_ids = {
        finding.check_id
        for finding in result.findings
    }

    assert result.target == "http://example.com"

    assert check_ids == {
        "HTTP-002",
        "HDR-001",
        "HDR-002",
        "HDR-003",
        "HDR-004",
        "HDR-005",
        "TLS-001",
        "TLS-002",
        "TLS-003",
        "TLS-004",
    }


def test_scan_invalid_url():
    result = scan("not-a-url")

    assert len(result.findings) == 1
    assert result.findings[0].check_id == "SCAN-001"
    assert result.findings[0].status == Status.ERROR


def test_scan_http_failure(monkeypatch):
    def fail_http(url):
        raise httpx.ConnectError("Connection refused")

    monkeypatch.setattr(
        "websec.scanner.collect_http",
        fail_http,
    )

    result = scan("https://example.com")

    assert len(result.findings) == 1
    assert result.findings[0].check_id == "SCAN-002"
    assert result.findings[0].status == Status.ERROR
    assert "Connection refused" in result.findings[0].evidence


def test_scan_uses_final_url_for_tls(monkeypatch):
    mock_collectors(monkeypatch)

    mock_tls = MagicMock(
        return_value=make_tls_result()
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        mock_tls,
    )

    scan("http://example.com")

    mock_tls.assert_called_once_with(
        "https://example.com"
    )


def test_scan_uses_final_response_headers(monkeypatch):
    mock_collectors(monkeypatch)

    result = scan("http://example.com")

    findings = {
        finding.check_id: finding
        for finding in result.findings
    }

    assert findings["HDR-001"].status == Status.PASS
    assert findings["HDR-003"].status == Status.PASS
    assert findings["HDR-004"].status == Status.PASS


def test_scan_empty_http_responses(monkeypatch):
    mock_collectors(monkeypatch)

    empty_result = HTTPResult(
        "https://example.com",
        "https://example.com",
        [],
    )

    monkeypatch.setattr(
        "websec.scanner.collect_http",
        lambda url: empty_result,
    )

    result = scan("https://example.com")

    findings = {
        finding.check_id: finding
        for finding in result.findings
    }

    assert findings["SCAN-003"].status == Status.UNKNOWN
    assert "TLS-001" in findings

    assert not any(
        check_id.startswith("HDR-")
        for check_id in findings
    )


def test_scan_tls_failure_preserves_http_findings(monkeypatch):
    mock_collectors(monkeypatch)

    failed_tls = TLSResult(
        target="https://example.com",
        error="Certificate verification failed",
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        lambda url: failed_tls,
    )

    result = scan("http://example.com")

    findings = {
        finding.check_id: finding
        for finding in result.findings
    }

    assert "HTTP-002" in findings
    assert "HDR-001" in findings
    assert findings["TLS-001"].status == Status.ERROR

    assert "Certificate verification failed" in (
        findings["TLS-001"].evidence
    )
