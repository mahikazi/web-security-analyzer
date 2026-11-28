import httpx

from datetime import datetime, timedelta, timezone

from websec.models import Status
from websec.http import HTTPResponse, HTTPResult
from websec.tls import TLSResult
from websec.scanner import scan


SECURE_HEADERS = {
    "strict-transport-security": "max-age=31536000",
    "content-security-policy": "default-src 'self'",
    "x-frame-options": "DENY",
    "x-content-type-options": "nosniff",
    "referrer-policy": "strict-origin-when-cross-origin",
}


def make_http_result():
    return HTTPResult(
        target="http://example.com",
        final_url="https://example.com",
        responses=[
            HTTPResponse(
                url="http://example.com",
                status_code=301,
                headers={
                    "location": "https://example.com"
                },
            ),
            HTTPResponse(
                url="https://example.com",
                status_code=200,
                headers=SECURE_HEADERS.copy(),
            ),
        ],
    )


def make_tls_result(url):
    return TLSResult(
        target=url,
        verified=True,
        expires_at=datetime.now(timezone.utc)
        + timedelta(days=90),
        protocol="TLSv1.3",
        cipher="TLS_AES_256_GCM_SHA384",
        cipher_bits=256,
    )


def test_scan_combines_all_analyzers(monkeypatch):
    monkeypatch.setattr(
        "websec.scanner.collect_http",
        lambda url: make_http_result(),
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        make_tls_result,
    )

    result = scan("http://example.com")

    check_ids = {
        finding.check_id
        for finding in result.findings
    }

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
        raise httpx.ConnectError("Connection failed")

    def unexpected_tls(url):
        pytest_message = "TLS should not run for failed HTTP targets"
        raise AssertionError(pytest_message)

    monkeypatch.setattr(
        "websec.scanner.collect_http",
        fail_http,
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        unexpected_tls,
    )

    result = scan("http://example.com")

    assert len(result.findings) == 1
    assert result.findings[0].check_id == "SCAN-002"
    assert result.findings[0].status == Status.ERROR


def test_scan_uses_final_url_for_tls(monkeypatch):
    captured = {}

    def mock_tls(url):
        captured["url"] = url
        return make_tls_result(url)

    monkeypatch.setattr(
        "websec.scanner.collect_http",
        lambda url: make_http_result(),
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        mock_tls,
    )

    scan("http://example.com")

    assert captured["url"] == "https://example.com"


def test_scan_uses_final_response_headers(monkeypatch):
    monkeypatch.setattr(
        "websec.scanner.collect_http",
        lambda url: make_http_result(),
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        make_tls_result,
    )

    result = scan("http://example.com")

    header_findings = [
        finding
        for finding in result.findings
        if finding.check_id.startswith("HDR-")
    ]

    assert len(header_findings) == 5

    assert all(
        finding.status == Status.PASS
        for finding in header_findings
    )


def test_scan_empty_http_responses(monkeypatch):
    http_result = HTTPResult(
        target="https://example.com",
        final_url="https://example.com",
        responses=[],
    )

    monkeypatch.setattr(
        "websec.scanner.collect_http",
        lambda url: http_result,
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        make_tls_result,
    )

    result = scan("https://example.com")

    check_ids = {
        finding.check_id
        for finding in result.findings
    }

    assert "SCAN-003" in check_ids
    assert "HTTP-004" in check_ids

    assert not any(
        check_id.startswith("HDR-")
        for check_id in check_ids
    )


def test_scan_tls_failure_preserves_http_findings(monkeypatch):
    monkeypatch.setattr(
        "websec.scanner.collect_http",
        lambda url: make_http_result(),
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        lambda url: TLSResult(
            target=url,
            verified=False,
            error="TLS connection failed",
        ),
    )

    result = scan("http://example.com")

    findings = {
        finding.check_id: finding
        for finding in result.findings
    }

    assert findings["HTTP-002"].status == Status.PASS
    assert findings["HDR-001"].status == Status.PASS
    assert findings["TLS-001"].status == Status.ERROR


def test_scan_http_failure_preserves_tls(monkeypatch):
    def fail_http(url):
        raise httpx.ConnectError("HTTP connection failed")

    monkeypatch.setattr(
        "websec.scanner.collect_http",
        fail_http,
    )

    monkeypatch.setattr(
        "websec.scanner.collect_tls",
        make_tls_result,
    )

    result = scan("https://example.com")

    findings = {
        finding.check_id: finding
        for finding in result.findings
    }

    assert findings["SCAN-002"].status == Status.ERROR
    assert findings["TLS-001"].status == Status.PASS
    assert findings["TLS-002"].status == Status.PASS
    assert findings["TLS-003"].status == Status.PASS
    assert findings["TLS-004"].status == Status.UNKNOWN
