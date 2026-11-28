import ssl

import pytest

from datetime import datetime, timedelta, timezone
from unittest.mock import MagicMock

from websec.models import Severity, Status
from websec.tls import TLSResult, collect_tls, analyze_tls


def make_tls_result(**kwargs):
    values = {
        "target": "https://example.com",
        "verified": True,
        "expires_at": datetime.now(timezone.utc)
        + timedelta(days=90),
        "protocol": "TLSv1.3",
        "cipher": "TLS_AES_256_GCM_SHA384",
        "cipher_bits": 256,
    }

    values.update(kwargs)

    return TLSResult(**values)


def get_finding(findings, check_id):
    return next(
        finding
        for finding in findings
        if finding.check_id == check_id
    )


def test_valid_certificate_passes():
    result = make_tls_result()
    findings = analyze_tls(result)

    assert len(findings) == 4
    assert get_finding(findings, "TLS-001").status == Status.PASS
    assert get_finding(findings, "TLS-002").status == Status.PASS
    assert get_finding(findings, "TLS-003").status == Status.PASS
    assert get_finding(findings, "TLS-004").status == Status.UNKNOWN


def test_certificate_expiring_soon_warns():
    result = make_tls_result(
        expires_at=datetime.now(timezone.utc)
        + timedelta(days=10)
    )

    finding = get_finding(
        analyze_tls(result),
        "TLS-002",
    )

    assert finding.status == Status.WARNING
    assert finding.severity == Severity.MEDIUM


def test_expired_certificate_fails():
    result = make_tls_result(
        expires_at=datetime.now(timezone.utc)
        - timedelta(days=1)
    )

    finding = get_finding(
        analyze_tls(result),
        "TLS-002",
    )

    assert finding.status == Status.FAIL
    assert finding.severity == Severity.HIGH


def test_legacy_tls_version_warns():
    result = make_tls_result(protocol="TLSv1")

    finding = get_finding(
        analyze_tls(result),
        "TLS-003",
    )

    assert finding.status == Status.WARNING
    assert finding.severity == Severity.HIGH


def test_unknown_tls_version():
    result = make_tls_result(protocol=None)

    finding = get_finding(
        analyze_tls(result),
        "TLS-003",
    )

    assert finding.status == Status.UNKNOWN


def test_unverified_certificate_reports_error():
    result = TLSResult(
        target="https://example.com",
        verified=False,
        error="Certificate verification failed.",
    )

    findings = analyze_tls(result)

    assert len(findings) == 1
    assert findings[0].check_id == "TLS-001"
    assert findings[0].status == Status.ERROR


def test_http_url_is_not_applicable():
    result = collect_tls("http://example.com")
    findings = analyze_tls(result)

    assert result.verified is False
    assert len(findings) == 1
    assert findings[0].status == Status.UNKNOWN


@pytest.mark.parametrize(
    "url",
    [
        "https://",
        "https://example.com:8443",
        "https://user:pass@example.com",
        "not-a-url",
    ],
)
def test_invalid_tls_targets(url):
    result = collect_tls(url)

    assert result.verified is False
    assert result.error is not None


def test_successful_tls_collection(monkeypatch):
    mock_connection = MagicMock()
    mock_context = MagicMock()
    mock_tls_socket = MagicMock()

    mock_connection.__enter__.return_value = mock_connection

    mock_context.wrap_socket.return_value.__enter__.return_value = (
        mock_tls_socket
    )

    mock_tls_socket.getpeercert.return_value = {
        "notAfter": "Dec 31 23:59:59 2030 GMT"
    }

    mock_tls_socket.version.return_value = "TLSv1.3"

    mock_tls_socket.cipher.return_value = (
        "TLS_AES_256_GCM_SHA384",
        "TLSv1.3",
        256,
    )

    mock_create_context = MagicMock(
        return_value=mock_context
    )

    monkeypatch.setattr(
        "websec.tls.socket.create_connection",
        lambda *args, **kwargs: mock_connection,
    )

    monkeypatch.setattr(
        "websec.tls.ssl.create_default_context",
        mock_create_context,
    )

    monkeypatch.setattr(
        "websec.tls.certifi.where",
        lambda: "/mock/ca-bundle.pem",
    )

    result = collect_tls("https://example.com")

    assert result.verified is True
    assert result.protocol == "TLSv1.3"
    assert result.cipher == "TLS_AES_256_GCM_SHA384"
    assert result.cipher_bits == 256
    assert result.expires_at is not None
    assert result.error is None

    mock_create_context.assert_called_once_with(
        cafile="/mock/ca-bundle.pem"
    )

    mock_context.wrap_socket.assert_called_once_with(
        mock_connection,
        server_hostname="example.com",
    )


def test_tls_network_failure(monkeypatch):
    def fail_connection(*args, **kwargs):
        raise OSError("Connection failed")

    monkeypatch.setattr(
        "websec.tls.socket.create_connection",
        fail_connection,
    )

    result = collect_tls("https://example.com")

    assert result.verified is False
    assert result.error is not None
    assert "TLS connection failed" in result.error


def test_tls_certificate_verification_failure(monkeypatch):
    mock_connection = MagicMock()
    mock_context = MagicMock()

    mock_context.wrap_socket.side_effect = (
        ssl.SSLCertVerificationError(
            "Certificate verification failed"
        )
    )

    monkeypatch.setattr(
        "websec.tls.socket.create_connection",
        lambda *args, **kwargs: mock_connection,
    )

    monkeypatch.setattr(
        "websec.tls.ssl.create_default_context",
        lambda **kwargs: mock_context,
    )

    result = collect_tls("https://example.com")

    assert result.verified is False
    assert result.error is not None
    assert "Certificate verification failed" in result.error


def test_tls_rejects_port_zero():
    result = collect_tls("https://example.com:0")

    assert result.verified is False
    assert result.error is not None
    assert "port 443" in result.error
