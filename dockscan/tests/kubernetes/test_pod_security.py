"""Unit tests for Kubernetes Step 4: container & pod security checks."""

import tempfile
import unittest
from pathlib import Path

from dockscan.kubernetes import check_pod_security, scan_kubernetes_path

INSECURE_POD_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: privileged-app
  namespace: prod
spec:
  template:
    spec:
      hostPID: true
      hostNetwork: true
      hostIPC: true
      shareProcessNamespace: true
      volumes:
        - name: docker-sock
          hostPath:
            path: /var/run/docker.sock
        - name: scratch-host
          hostPath:
            path: /tmp/data
      containers:
        - name: app
          image: myapp:1.0
          volumeMounts:
            - name: docker-sock
              mountPath: /var/run/docker.sock
            - name: scratch-host
              mountPath: /data
              readOnly: true
          securityContext:
            privileged: true
            runAsUser: 0
            allowPrivilegeEscalation: true
            capabilities:
              add: ["SYS_ADMIN", "NET_ADMIN"]
""".strip()

MISSING_DEFAULTS_POD_YAML = """
apiVersion: v1
kind: Pod
metadata:
  name: defaults-pod
spec:
  containers:
    - name: web
      image: nginx:1.25
""".strip()

HARDENED_POD_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-web
spec:
  template:
    spec:
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      volumes:
        - name: tmp-vol
          emptyDir: {}
      containers:
        - name: web
          image: nginx:1.25
          volumeMounts:
            - name: tmp-vol
              mountPath: /tmp
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
""".strip()


class PodSecurityTests(unittest.TestCase):
    def test_detects_separate_findings_for_privileged_root_caps_mounts_and_namespaces(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "insecure.yaml"
            manifest.write_text(INSECURE_POD_YAML, encoding="utf-8")
            report = scan_kubernetes_path(manifest)

        rule_ids = {f.rule_id for f in report.findings}
        for expected in (
            "K8S-001",  # privileged: true
            "K8S-002",  # runAsUser: 0
            "K8S-003",  # missing runAsNonRoot: true
            "K8S-004",  # allowPrivilegeEscalation: true
            "K8S-005",  # dangerous capabilities (SYS_ADMIN, NET_ADMIN)
            "K8S-006",  # missing drop: ALL
            "K8S-007",  # readOnlyRootFilesystem not enabled
            "K8S-008",  # hostPath (/tmp/data)
            "K8S-009",  # sensitive hostPath (/var/run/docker.sock)
            "K8S-010",  # writable hostPath mount (docker-sock without readOnly: true)
            "K8S-011",  # hostPID
            "K8S-012",  # hostNetwork
            "K8S-013",  # hostIPC
            "K8S-014",  # shareProcessNamespace
        ):
            self.assertIn(expected, rule_ids)

        # Ensure separate findings with distinct severities
        by_rule = {f.rule_id: f for f in report.findings}
        self.assertEqual(by_rule["K8S-001"].severity, "Critical")
        self.assertEqual(by_rule["K8S-002"].severity, "High")
        self.assertEqual(by_rule["K8S-005"].severity, "Critical")
        self.assertEqual(by_rule["K8S-009"].severity, "Critical")
        self.assertEqual(by_rule["K8S-011"].severity, "Critical")

    def test_distinguishes_missing_settings_from_explicit_unsafe_values(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            insecure = Path(tmpdir) / "explicit.yaml"
            missing = Path(tmpdir) / "missing.yaml"
            insecure.write_text(INSECURE_POD_YAML, encoding="utf-8")
            missing.write_text(MISSING_DEFAULTS_POD_YAML, encoding="utf-8")

            explicit_report = scan_kubernetes_path(insecure)
            missing_report = scan_kubernetes_path(missing)

        missing_rules = {f.rule_id: f for f in missing_report.findings}
        # Absent runAsNonRoot should NOT emit K8S-002 (explicit root) and has lower confidence/severity
        self.assertNotIn("K8S-002", missing_rules)
        self.assertEqual(missing_rules["K8S-003"].severity, "Medium")
        self.assertLess(missing_rules["K8S-003"].confidence_score or 0, 0.85)
        self.assertEqual(missing_rules["K8S-004"].severity, "Medium")

        explicit_rules = {f.rule_id: f for f in explicit_report.findings}
        self.assertEqual(explicit_rules["K8S-002"].severity, "High")
        self.assertEqual(explicit_rules["K8S-002"].confidence_score, 1.0)
        self.assertEqual(explicit_rules["K8S-004"].severity, "High")
        self.assertEqual(explicit_rules["K8S-004"].confidence_score, 0.95)

    def test_hardened_pod_passes_pod_security_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "hardened.yaml"
            manifest.write_text(HARDENED_POD_YAML, encoding="utf-8")
            report = scan_kubernetes_path(manifest, checks=[check_pod_security])

        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
