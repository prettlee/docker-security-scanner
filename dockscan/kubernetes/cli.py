"""CLI for standalone Kubernetes manifest security scanning."""

import argparse
import os
import sys
from typing import List, Optional

from dockscan.kubernetes.aggregator import scan_kubernetes_path
from dockscan.kubernetes.manifest_loader import ManifestLoadError
from dockscan.reporting import (
    FAIL_ON_CHOICES,
    format_json_report,
    format_terminal_report,
    should_fail_ci,
    write_github_summary,
    write_html_report,
    write_json_report,
    write_sarif_report,
)


def build_parser() -> argparse.ArgumentParser:
    """Build argument parser for `python3 -m dockscan.kubernetes`."""
    parser = argparse.ArgumentParser(
        prog="dockscan.kubernetes",
        description="Statically analyze Kubernetes YAML manifests for security misconfigurations.",
    )
    parser.add_argument(
        "target",
        help="Path to a Kubernetes YAML file or directory of manifests.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail immediately if any YAML file is malformed.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Print the scan report as JSON.",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Write the JSON report to the specified file path.",
    )
    parser.add_argument(
        "--html",
        help="Write an interactive HTML dashboard report to the specified path.",
    )
    parser.add_argument(
        "--sarif",
        help="Write a SARIF v2.1.0 report for GitHub Code Scanning to the specified path.",
    )
    parser.add_argument(
        "--fail-on",
        choices=FAIL_ON_CHOICES,
        default="low",
        help="Minimum severity that causes a non-zero exit code (default: low).",
    )
    parser.add_argument(
        "--github-summary",
        action="store_true",
        help="Append a Markdown security summary to $GITHUB_STEP_SUMMARY.",
    )
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    """CLI entry point. Returns 0 if passing, 1 if threshold met, 2 on load error."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        report = scan_kubernetes_path(args.target, strict=args.strict)
    except ManifestLoadError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(format_json_report(report))
    else:
        print(format_terminal_report(report))

    if args.output:
        write_json_report(report, args.output)
    if args.html:
        write_html_report(report, args.html)
    if args.sarif:
        write_sarif_report(report, args.sarif)
    if args.github_summary:
        write_github_summary(report, os.environ.get("GITHUB_STEP_SUMMARY"))

    return 1 if should_fail_ci(report, fail_on=args.fail_on) else 0
