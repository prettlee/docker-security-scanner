"""Unit tests for Kubernetes Step 6: resource limits/requests and workload config checks."""

import tempfile
import unittest
from pathlib import Path

from dockscan.kubernetes import (
    check_general_security,
    check_resource_limits,
    scan_kubernetes_path,
)

INCOMPLETE_WORKLOAD_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-app
spec:
  template:
    spec:
      containers:
        - name: app
          image: nginx:latest
          resources:
            requests:
              cpu: "100m"
""".strip()

PARTIAL_PROBE_AND_UNTAGGED_YAML = """
apiVersion: v1
kind: Pod
metadata:
  name: worker
spec:
  serviceAccountName: default
  automountServiceAccountToken: true
  containers:
    - name: worker
      image: python
      imagePullPolicy: IfNotPresent
      livenessProbe:
        httpGet:
          path: /healthz
          port: 8080
      resources:
        requests:
          cpu: "100m"
          memory: "128Mi"
        limits:
          cpu: "500m"
          memory: "256Mi"
""".strip()

HARDENED_CONFIG_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: hardened-api
spec:
  template:
    spec:
      serviceAccountName: api-sa
      automountServiceAccountToken: false
      initContainers:
        - name: init-migrations
          image: migrate/migrate@sha256:abcdef0123456789
          resources:
            requests:
              cpu: "50m"
              memory: "64Mi"
            limits:
              cpu: "200m"
              memory: "128Mi"
      containers:
        - name: api
          image: myrepo/api:1.4.2
          imagePullPolicy: Always
          livenessProbe:
            httpGet:
              path: /live
              port: 8080
          readinessProbe:
            httpGet:
              path: /ready
              port: 8080
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
""".strip()


class ResourceAndConfigChecksTests(unittest.TestCase):
    def test_distinguishes_missing_limits_from_missing_requests_and_flags_latest(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "incomplete.yaml"
            manifest.write_text(INCOMPLETE_WORKLOAD_YAML, encoding="utf-8")
            report = scan_kubernetes_path(
                manifest, checks=[check_resource_limits, check_general_security]
            )

        rules = {f.rule_id: f for f in report.findings}
        # CPU request is set, so K8S-022 should NOT trigger; limits + memory request SHOULD
        self.assertIn("K8S-020", rules)  # missing CPU limit
        self.assertIn("K8S-021", rules)  # missing memory limit
        self.assertNotIn("K8S-022", rules)
        self.assertIn("K8S-023", rules)  # missing memory request
        self.assertEqual(rules["K8S-020"].severity, "Medium")
        self.assertEqual(rules["K8S-023"].severity, "Low")

        # Image :latest, pullPolicy, probes, serviceAccount, automountToken
        self.assertIn("K8S-024", rules)
        self.assertEqual(rules["K8S-024"].severity, "High")
        self.assertIn("K8S-025", rules)
        self.assertIn("K8S-026", rules)
        self.assertIn("K8S-027", rules)
        self.assertIn("K8S-028", rules)

    def test_detects_partial_probe_default_sa_explicit_automount_and_untagged_image(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "partial.yaml"
            manifest.write_text(PARTIAL_PROBE_AND_UNTAGGED_YAML, encoding="utf-8")
            report = scan_kubernetes_path(
                manifest, checks=[check_resource_limits, check_general_security]
            )

        rules = {f.rule_id: f for f in report.findings}
        self.assertEqual(rules["K8S-024"].severity, "Medium")  # untagged -> defaults to latest
        self.assertEqual(rules["K8S-025"].severity, "Low")
        self.assertEqual(rules["K8S-026"].severity, "Low")  # only readinessProbe missing
        self.assertIn("readinessProbe", rules["K8S-026"].title)
        self.assertEqual(rules["K8S-027"].severity, "Medium")
        self.assertEqual(rules["K8S-028"].severity, "Medium")  # explicit true

    def test_hardened_workload_passes_resource_and_general_checks(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "hardened.yaml"
            manifest.write_text(HARDENED_CONFIG_YAML, encoding="utf-8")
            report = scan_kubernetes_path(
                manifest, checks=[check_resource_limits, check_general_security]
            )

        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
