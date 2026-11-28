import argparse

from rich.console import Console
from rich.table import Table
from rich.text import Text

from websec.models import ScanResult, Status
from websec.reporting import summarize, save_report
from websec.scanner import scan


STATUS_COLORS = {
    Status.PASS: "green",
    Status.FAIL: "red",
    Status.WARNING: "yellow",
    Status.ERROR: "red",
    Status.UNKNOWN: "dim",
}


def display_results(
    result: ScanResult,
    console: Console,
) -> None:
    """Display scan findings in the terminal."""

    console.print("\n[bold cyan]WEBSEC — Web Security Analyzer[/]")
    console.print("Target:", Text(result.target))

    if console.width < 100:
        for finding in result.findings:
            console.rule(
                Text(finding.check_id),
                style="dim",
            )

            console.print(
                Text(finding.title, style="bold")
            )

            console.print(
                Text(
                    f"Status: {finding.status.value.upper()}",
                    style=STATUS_COLORS[finding.status],
                )
            )

            console.print(
                f"Severity: {finding.severity.value.upper()}"
            )

            console.print(
                "Evidence:",
                Text(finding.evidence),
            )

    else:
        table = Table(
            title="Security Findings",
            show_lines=True,
        )

        table.add_column("Check ID", no_wrap=True)
        table.add_column("Finding", ratio=2)
        table.add_column("Severity", no_wrap=True)
        table.add_column("Status", no_wrap=True)
        table.add_column("Evidence", ratio=3)

        for finding in result.findings:
            table.add_row(
                Text(finding.check_id),
                Text(finding.title),
                Text(finding.severity.value.upper()),
                Text(
                    finding.status.value.upper(),
                    style=STATUS_COLORS[finding.status],
                ),
                Text(finding.evidence),
            )

        console.print(table)

    summary = summarize(result)

    console.print("\n[bold]Scan Summary[/]")

    for status, count in summary.items():
        console.print(
            f"{status.upper()}: {count}",
            style=STATUS_COLORS[Status(status)],
        )

    recommendations = [
        finding
        for finding in result.findings
        if finding.status in {
            Status.FAIL,
            Status.WARNING,
            Status.ERROR,
        }
    ]

    if recommendations:
        console.print("\n[bold]Recommendations[/]")

        for finding in recommendations:
            console.print(
                Text(
                    f"{finding.check_id}: "
                    f"{finding.recommendation}"
                )
            )


def main(argv: list[str] | None = None) -> int:
    """Run the WEBSEC command-line interface."""

    parser = argparse.ArgumentParser(
        prog="websec",
        description="Analyze web security configurations.",
    )

    parser.add_argument(
        "url",
        help="Target HTTP or HTTPS URL",
    )

    parser.add_argument(
        "-o",
        "--output",
        help="Save scan results to a JSON file",
    )

    args = parser.parse_args(argv)

    console = Console()

    with console.status("Running security scan..."):
        result = scan(args.url)

    display_results(result, console)

    if args.output:
        try:
            output_path = save_report(
                result,
                args.output,
            )

            console.print(
                "Report saved:",
                Text(str(output_path), style="green"),
            )

        except OSError as exc:
            console.print(
                Text(
                    f"Could not save report: {exc}",
                    style="red",
                )
            )

            return 1

    if any(
        finding.status == Status.ERROR
        for finding in result.findings
    ):
        return 1

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
