import json

from websec.models import (
    Finding,
    ScanResult,
    Severity,
    Status,
)

from websec.reporting import (
    summarize,
    to_dict,
    to_json,
    save_report,
)


def make_result():
    return ScanResult(
        target="https://example.com",
        findings=[
            Finding(
                check_id="HDR-001",
                title="HSTS",
                severity=Severity.INFO,
                status=Status.PASS,
                description="HSTS is configured.",
                evidence="max-age=31536000",
                recommendation="Maintain configuration.",
            ),
            Finding(
                check_id="HDR-002",
                title="Content Security Policy",
                severity=Severity.MEDIUM,
                status=Status.WARNING,
                description="CSP is missing.",
                evidence="Header not found.",
                recommendation="Configure CSP.",
            ),
        ],
    )


def test_empty_summary():
    result = ScanResult(
        target="https://example.com"
    )

    assert summarize(result) == {
        "pass": 0,
        "fail": 0,
        "warning": 0,
        "error": 0,
        "unknown": 0,
    }


def test_summary_counts_findings():
    summary = summarize(make_result())

    assert summary["pass"] == 1
    assert summary["warning"] == 1
    assert summary["fail"] == 0
    assert summary["error"] == 0
    assert summary["unknown"] == 0


def test_to_dict_preserves_target():
    report = to_dict(make_result())

    assert report["target"] == "https://example.com"
    assert len(report["findings"]) == 2


def test_to_dict_serializes_enums():
    report = to_dict(make_result())

    finding = report["findings"][0]

    assert finding["status"] == "pass"
    assert finding["severity"] == "info"


def test_to_dict_preserves_finding_fields():
    report = to_dict(make_result())

    finding = report["findings"][0]

    assert finding == {
        "check_id": "HDR-001",
        "title": "HSTS",
        "severity": "info",
        "status": "pass",
        "description": "HSTS is configured.",
        "evidence": "max-age=31536000",
        "recommendation": "Maintain configuration.",
    }


def test_to_json_is_valid_json():
    result = make_result()

    report = json.loads(to_json(result))

    assert report == to_dict(result)


def test_save_report(tmp_path):
    output = tmp_path / "report.json"

    saved_path = save_report(
        make_result(),
        output,
    )

    assert saved_path == output
    assert output.exists()

    report = json.loads(
        output.read_text(encoding="utf-8")
    )

    assert report["target"] == "https://example.com"


def test_save_report_creates_parent_directory(tmp_path):
    output = (
        tmp_path
        / "reports"
        / "example"
        / "report.json"
    )

    save_report(make_result(), output)

    assert output.exists()