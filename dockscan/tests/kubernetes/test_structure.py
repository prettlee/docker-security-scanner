"""Unit tests for Kubernetes Step 1: package structure and Dockscan integration."""

import tempfile
import unittest
from pathlib import Path

from dockscan.kubernetes import (
    DEFAULT_K8S_CHECKS,
    ContainerSpec,
    KubernetesResource,
    ManifestDocument,
    ManifestLoadError,
    PodSpec,
    check_pod_security,
    discover_manifest_files,
    parse_manifests,
    scan_kubernetes_path,
    scan_kubernetes_resources,
)
from dockscan.models.finding import Finding, ScanReport
from dockscan.reporting import format_json_report, format_terminal_report


class KubernetesStructureTests(unittest.TestCase):
    def test_discovers_yaml_and_yml_files_in_directory(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            root = Path(tmpdir)
            (root / "deploy.yaml").write_text("kind: Deployment\n", encoding="utf-8")
            sub = root / "nested"
            sub.mkdir()
            (sub / "svc.yml").write_text("kind: Service\n", encoding="utf-8")
            (sub / "README.md").write_text("ignore me\n", encoding="utf-8")

            found = discover_manifest_files(root)
            names = [p.name for p in found]
            self.assertEqual(names, ["deploy.yaml", "svc.yml"])

    def test_missing_path_raises_manifest_load_error(self) -> None:
        with self.assertRaises(ManifestLoadError):
            discover_manifest_files("/nonexistent/k8s/path")

    def test_parses_document_stub_and_reuses_dockscan_finding_reporting(self) -> None:
        doc = ManifestDocument(
            file_path="k8s/deploy.yaml",
            document_index=0,
            data={"apiVersion": "apps/v1", "kind": "Deployment", "metadata": {"name": "web"}},
        )
        resources = parse_manifests([doc])
        self.assertEqual(len(resources), 1)
        self.assertEqual(resources[0].kind, "Deployment")
        self.assertEqual(resources[0].name, "web")

        # Verify aggregator works with custom check returning Dockscan Finding
        def sample_check(res: KubernetesResource):
            return [
                Finding(
                    rule_id="K8S-TEST",
                    title=f"Sample finding on {res.name}",
                    severity="High",
                    confidence="High",
                    source="kubernetes",
                    location=f"{res.file_path}:Deployment/{res.name}",
                    redacted_secret="spec.template",
                    description="Sample check",
                    remediation="Fix config",
                    category="misconfiguration",
                )
            ]

        report = scan_kubernetes_resources(
            resources,
            target="./k8s/",
            files_scanned=1,
            checks=[sample_check],
        )
        self.assertIsInstance(report, ScanReport)
        self.assertEqual(len(report.findings), 1)
        self.assertIn("DOCKSCAN SECURITY REPORT", format_terminal_report(report))
        self.assertIn("K8S-TEST", format_json_report(report))

    def test_default_checks_and_path_scan_integrate_cleanly(self) -> None:
        self.assertEqual(len(DEFAULT_K8S_CHECKS), 4)
        res = KubernetesResource(
            kind="Pod",
            name="api",
            pod_spec=PodSpec(
                security_context={"runAsNonRoot": True, "runAsUser": 10001},
                containers=[
                    ContainerSpec(
                        name="api",
                        image="nginx:1.25",
                        security_context={
                            "privileged": False,
                            "allowPrivilegeEscalation": False,
                            "readOnlyRootFilesystem": True,
                            "capabilities": {"drop": ["ALL"]},
                        },
                    )
                ],
            ),
        )
        report = scan_kubernetes_resources([res], checks=[check_pod_security])
        self.assertEqual(report.findings, [])

        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "pod.yaml"
            manifest.write_text("kind: Pod\n", encoding="utf-8")
            path_report = scan_kubernetes_path(manifest)
            self.assertEqual(path_report.findings, [])


if __name__ == "__main__":
    unittest.main()
