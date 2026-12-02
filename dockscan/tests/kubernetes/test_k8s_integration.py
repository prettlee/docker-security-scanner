"""End-to-end integration tests for Kubernetes scanning, fixtures, CLI, and reports."""

import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from dockscan.kubernetes import scan_kubernetes_path
from dockscan.kubernetes.cli import main as k8s_main
from dockscan.reporting import (
    format_html_report,
    format_json_report,
    format_sarif_report,
    format_terminal_report,
)
from dockscan.scanner import main as dockscan_main

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"


class KubernetesIntegrationTests(unittest.TestCase):
    def test_secure_deployment_fixture_produces_zero_findings(self) -> None:
        report = scan_kubernetes_path(FIXTURES_DIR / "secure_deployment.yaml")
        self.assertEqual(report.findings, [])

    def test_vulnerable_deployment_fixture_detects_expected_risks(self) -> None:
        report = scan_kubernetes_path(FIXTURES_DIR / "vulnerable_deployment.yaml")
        rule_ids = {f.rule_id for f in report.findings}
        for expected in (
            "K8S-001",  # privileged: true
            "K8S-002",  # runAsUser: 0
            "K8S-004",  # allowPrivilegeEscalation: true
            "K8S-005",  # SYS_ADMIN
            "K8S-009",  # /var/run/docker.sock
            "K8S-011",  # hostPID
            "K8S-012",  # hostNetwork
            "K8S-020",  # missing CPU limit
            "K8S-024",  # nginx:latest
            "K8S-026",  # missing probes
            "K8S-027",  # default ServiceAccount
        ):
            self.assertIn(expected, rule_ids)

    def test_directory_scan_and_all_report_formats(self) -> None:
        report = scan_kubernetes_path(FIXTURES_DIR)
        self.assertEqual(report.files_scanned, 5)
        self.assertGreaterEqual(len(report.findings), 20)

        terminal = format_terminal_report(report)
        self.assertIn("DOCKSCAN SECURITY REPORT", terminal)
        self.assertIn("CRITICAL:", terminal)

        parsed_json = json.loads(format_json_report(report))
        self.assertEqual(parsed_json["report_version"], "1.0")
        self.assertGreater(parsed_json["summary"]["total_findings"], 0)

        html_out = format_html_report(report)
        self.assertIn("<!DOCTYPE html>", html_out)
        self.assertIn("DOCKSCAN SECURITY REPORT", html_out)

        sarif_out = json.loads(format_sarif_report(report))
        self.assertEqual(sarif_out["version"], "2.1.0")
        self.assertGreater(len(sarif_out["runs"][0]["results"]), 0)

        # Ensure raw secrets from exposed_secrets.yaml are never leaked in any output
        for raw_secret in (
            "example-secret-value",
            "ExampleConfigPassword99",
            "ExampleArgToken12345",
            "ZXhhbXBsZS1zZWNyZXQ=",
        ):
            self.assertNotIn(raw_secret, terminal)
            self.assertNotIn(raw_secret, html_out)
            self.assertNotIn(raw_secret, json.dumps(sarif_out))

    def test_kubernetes_cli_and_dockscan_k8s_flag(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            out_json = Path(tmpdir) / "k8s.json"
            out_html = Path(tmpdir) / "k8s.html"
            out_sarif = Path(tmpdir) / "k8s.sarif"

            buf_vuln = io.StringIO()
            with redirect_stdout(buf_vuln):
                code = k8s_main(
                    [
                        str(FIXTURES_DIR),
                        "--json",
                        "--output",
                        str(out_json),
                        "--html",
                        str(out_html),
                        "--sarif",
                        str(out_sarif),
                    ]
                )
            self.assertEqual(code, 1)
            self.assertTrue(out_json.is_file())
            self.assertTrue(out_html.is_file())
            self.assertTrue(out_sarif.is_file())

            buf_clean = io.StringIO()
            with redirect_stdout(buf_clean):
                clean_code = k8s_main([str(FIXTURES_DIR / "secure_deployment.yaml")])
            self.assertEqual(clean_code, 0)
            self.assertIn("[PASS]", buf_clean.getvalue())

            buf_unified = io.StringIO()
            with redirect_stdout(buf_unified):
                unified_code = dockscan_main(
                    ["--k8s", str(FIXTURES_DIR / "insecure_rbac.yaml")]
                )
            self.assertEqual(unified_code, 1)
            self.assertIn("DOCKSCAN SECURITY REPORT", buf_unified.getvalue())

        err_buf = io.StringIO()
        with redirect_stderr(err_buf):
            self.assertEqual(k8s_main(["/nonexistent/k8s/"]), 2)
        self.assertIn("not found", err_buf.getvalue())


if __name__ == "__main__":
    unittest.main()
