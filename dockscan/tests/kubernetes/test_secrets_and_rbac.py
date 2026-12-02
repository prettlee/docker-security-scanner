"""Unit tests for Kubernetes Step 7: secrets scanning and RBAC analysis."""

import tempfile
import unittest
from pathlib import Path

from dockscan.kubernetes import (
    check_k8s_secrets,
    check_rbac,
    scan_kubernetes_path,
)

FAKE_AWS_KEY = "AKIA" + "IOSFODNN7EXAMPLE"
FAKE_DB_PASS = "ExampleSecretValue99"

K8S_SECRETS_YAML = f"""
apiVersion: apps/v1
kind: Deployment
metadata:
  name: leaky-app
  annotations:
    debug.auth_token: "AnnotationSecretToken12345"
spec:
  template:
    metadata:
      labels:
        env: prod
    spec:
      containers:
        - name: app
          image: myrepo/app:1.0.0
          command: ["/bin/sh", "-c"]
          args: ["curl -u deploy:{FAKE_DB_PASS} https://internal.example.com"]
          env:
            - name: AWS_SECRET_ACCESS_KEY
              value: "example-secret-value"
            - name: AWS_ACCESS_KEY_ID
              value: "{FAKE_AWS_KEY}"
            - name: SAFE_SECRET_REF
              valueFrom:
                secretKeyRef:
                  name: vault-synced-secret
                  key: token
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: app-config
data:
  DB_PASSWORD: "{FAKE_DB_PASS}"
  LOG_LEVEL: "info"
---
apiVersion: v1
kind: Secret
metadata:
  name: db-credentials
type: Opaque
data:
  password: c3VwZXJzZWNyZXQ=
""".strip()

K8S_RBAC_YAML = """
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: god-role
rules:
  - apiGroups: ["*"]
    resources: ["*"]
    verbs: ["*"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: secret-reader
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["secrets"]
    verbs: ["get", "list"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata:
  name: admin-sa-binding
subjects:
  - kind: ServiceAccount
    name: app-sa
    namespace: prod
roleRef:
  kind: ClusterRole
  name: cluster-admin
  apiGroup: rbac.authorization.k8s.io
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: secret-reader-binding
  namespace: prod
subjects:
  - kind: ServiceAccount
    name: worker-sa
    namespace: prod
  - kind: Group
    name: system:unauthenticated
roleRef:
  kind: Role
  name: secret-reader
  apiGroup: rbac.authorization.k8s.io
""".strip()

LEAST_PRIVILEGE_RBAC_YAML = """
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata:
  name: configmap-reader
  namespace: prod
rules:
  - apiGroups: [""]
    resources: ["configmaps"]
    verbs: ["get"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata:
  name: read-config
  namespace: prod
subjects:
  - kind: ServiceAccount
    name: app-sa
    namespace: prod
roleRef:
  kind: Role
  name: configmap-reader
  apiGroup: rbac.authorization.k8s.io
""".strip()


class SecretsAndRbacTests(unittest.TestCase):
    def test_detects_secrets_across_env_configmap_args_annotations_and_secret_manifest(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "secrets.yaml"
            manifest.write_text(K8S_SECRETS_YAML, encoding="utf-8")
            report = scan_kubernetes_path(manifest, checks=[check_k8s_secrets])

        # SAFE_SECRET_REF uses valueFrom.secretKeyRef and must NOT be flagged
        self.assertFalse(
            any("SAFE_SECRET_REF" in f.location for f in report.findings)
        )
        # LOG_LEVEL=info must NOT be flagged
        self.assertFalse(
            any("LOG_LEVEL" in f.location for f in report.findings)
        )

        locations = "\n".join(f.location for f in report.findings)
        self.assertIn("metadata.annotations: debug.auth_token", locations)
        self.assertIn("env: AWS_SECRET_ACCESS_KEY", locations)
        self.assertIn("env: AWS_ACCESS_KEY_ID", locations)
        self.assertIn("ConfigMap.data: DB_PASSWORD", locations)
        self.assertIn("command/args", locations)

        # Kubernetes Secret manifest flagged distinctly (base64 is not encryption)
        k8s030 = [f for f in report.findings if f.rule_id == "K8S-030"]
        self.assertEqual(len(k8s030), 1)
        self.assertEqual(k8s030[0].severity, "Medium")

        # Raw credentials must NEVER appear in redacted_secret or description
        for f in report.findings:
            for raw_secret in (
                "example-secret-value",
                FAKE_AWS_KEY,
                FAKE_DB_PASS,
                "AnnotationSecretToken12345",
                "c3VwZXJzZWNyZXQ=",
            ):
                self.assertNotIn(raw_secret, f.redacted_secret)

    def test_detects_wildcard_secrets_access_cluster_admin_and_serviceaccount_bindings(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "rbac.yaml"
            manifest.write_text(K8S_RBAC_YAML, encoding="utf-8")
            report = scan_kubernetes_path(manifest, checks=[check_rbac])

        rule_ids = {f.rule_id for f in report.findings}
        for expected in ("K8S-031", "K8S-032", "K8S-034", "K8S-035", "K8S-036"):
            self.assertIn(expected, rule_ids)

        # Wildcard ClusterRole and cluster-admin binding should be Critical
        crit_rules = {f.rule_id for f in report.findings if f.severity == "Critical"}
        self.assertIn("K8S-031", crit_rules)
        self.assertIn("K8S-034", crit_rules)
        self.assertIn("K8S-036", crit_rules)

        # Cross-resource ServiceAccount bound to custom secret-reader Role flagged by K8S-035
        k8s035 = [f for f in report.findings if f.rule_id == "K8S-035"]
        self.assertEqual(len(k8s035), 2)

    def test_least_privilege_rbac_passes_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "clean_rbac.yaml"
            manifest.write_text(LEAST_PRIVILEGE_RBAC_YAML, encoding="utf-8")
            report = scan_kubernetes_path(manifest, checks=[check_rbac])

        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
