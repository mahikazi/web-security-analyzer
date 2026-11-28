import json
from pathlib import Path

from websec.models import ScanResult, Status


def summarize(result: ScanResult) -> dict[str, int]:
    """Count findings by status."""

    summary = {
        status.value: 0
        for status in Status
    }

    for finding in result.findings:
        summary[finding.status.value] += 1

    return summary


def to_dict(result: ScanResult) -> dict:
    """Convert a scan result into a JSON-compatible dictionary."""

    return {
        "target": result.target,
        "summary": summarize(result),
        "findings": [
            {
                "check_id": finding.check_id,
                "title": finding.title,
                "severity": finding.severity.value,
                "status": finding.status.value,
                "description": finding.description,
                "evidence": finding.evidence,
                "recommendation": finding.recommendation,
            }
            for finding in result.findings
        ],
    }


def to_json(result: ScanResult) -> str:
    """Serialize a scan result as formatted JSON."""

    return json.dumps(
        to_dict(result),
        indent=4,
        ensure_ascii=False,
    )


def save_report(
    result: ScanResult,
    path: str | Path,
) -> Path:
    """Save a scan result to a JSON file."""

    output_path = Path(path)

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output_path.write_text(
        to_json(result) + "\n",
        encoding="utf-8",
    )

    return output_path
