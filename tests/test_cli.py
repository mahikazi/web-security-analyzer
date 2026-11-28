import json

from io import StringIO
from rich.console import Console

from websec.cli import main, display_results
from websec.models import Finding, ScanResult, Severity, Status


def make_result(status=Status.PASS):
    return ScanResult(
        target="https://example.com",
        findings=[
            Finding(
                check_id="HDR-001",
                title="HSTS",
                severity=Severity.INFO,
                status=status,
                description="HSTS configuration check.",
                evidence="Sample evidence.",
                recommendation="Review HSTS configuration.",
            )
        ],
    )


def test_cli_displays_results(monkeypatch, capsys):
    monkeypatch.setattr(
        "websec.cli.scan",
        lambda url: make_result(),
    )

    exit_code = main(["https://example.com"])

    output = capsys.readouterr().out

    assert exit_code == 0
    assert "WEBSEC" in output
    assert "HDR-001" in output
    assert "PASS" in output


def test_cli_exports_json(monkeypatch, tmp_path):
    monkeypatch.setattr(
        "websec.cli.scan",
        lambda url: make_result(),
    )

    output = tmp_path / "report.json"

    exit_code = main(
        [
            "https://example.com",
            "--output",
            str(output),
        ]
    )

    assert exit_code == 0
    assert output.exists()

    report = json.loads(
        output.read_text(encoding="utf-8")
    )

    assert report["target"] == "https://example.com"


def test_cli_returns_error_exit_code(monkeypatch):
    monkeypatch.setattr(
        "websec.cli.scan",
        lambda url: make_result(Status.ERROR),
    )

    exit_code = main(["https://example.com"])

    assert exit_code == 1


def test_cli_handles_report_write_failure(
    monkeypatch,
    capsys,
):
    monkeypatch.setattr(
        "websec.cli.scan",
        lambda url: make_result(),
    )

    def fail_save(result, path):
        raise OSError("Permission denied")

    monkeypatch.setattr(
        "websec.cli.save_report",
        fail_save,
    )

    exit_code = main(
        [
            "https://example.com",
            "--output",
            "report.json",
        ]
    )

    output = capsys.readouterr().out

    assert exit_code == 1
    assert "Could not save report" in output


def test_cli_security_failure_is_reported(monkeypatch):
    monkeypatch.setattr(
        "websec.cli.scan",
        lambda url: make_result(Status.FAIL),
    )

    exit_code = main(["https://example.com"])

    assert exit_code == 0


def test_cli_narrow_terminal():
    output = StringIO()

    console = Console(
        file=output,
        width=40,
        color_system=None,
    )

    display_results(make_result(), console)

    text = output.getvalue()

    assert "HDR-001" in text
    assert "Status: PASS" in text
    assert "Severity: INFO" in text
    assert "Sample evidence." in text


def test_cli_wide_terminal():
    output = StringIO()

    console = Console(
        file=output,
        width=120,
        color_system=None,
    )

    display_results(make_result(), console)

    text = output.getvalue()

    assert "Security Findings" in text
    assert "HDR-001" in text
    assert "PASS" in text
    assert "Sample evidence." in text
