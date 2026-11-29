"""Unit tests for Kubernetes Step 2: PyYAML manifest loading."""

import tempfile
import unittest
from pathlib import Path

from dockscan.kubernetes import (
    ManifestLoadError,
    load_manifests,
    load_yaml_file,
    scan_kubernetes_path,
)

NGINX_DEPLOYMENT_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: nginx-deployment
spec:
  replicas: 2
  selector:
    matchLabels:
      app: nginx
  template:
    metadata:
      labels:
        app: nginx
    spec:
      containers:
        - name: nginx
          image: nginx:latest
          ports:
            - containerPort: 80
""".strip()

MULTI_DOC_YAML = """
apiVersion: v1
kind: Service
metadata:
  name: web-svc
---
# empty separator section below should be ignored
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-deploy
""".strip()


class ManifestLoaderTests(unittest.TestCase):
    def test_loads_single_yaml_and_yml_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            yaml_file = Path(tmpdir) / "deployment.yaml"
            yml_file = Path(tmpdir) / "service.yml"
            yaml_file.write_text(NGINX_DEPLOYMENT_YAML, encoding="utf-8")
            yml_file.write_text("apiVersion: v1\nkind: Service\nmetadata:\n  name: api\n", encoding="utf-8")

            docs = load_manifests(yaml_file)
            self.assertEqual(len(docs), 1)
            self.assertEqual(docs[0].data["kind"], "Deployment")
            self.assertEqual(docs[0].data["metadata"]["name"], "nginx-deployment")
            self.assertEqual(
                docs[0].data["spec"]["template"]["spec"]["containers"][0]["ports"][0]["containerPort"],
                80,
            )

            yml_docs = load_manifests(yml_file)
            self.assertEqual(len(yml_docs), 1)
            self.assertEqual(yml_docs[0].data["kind"], "Service")

    def test_loads_multi_document_yaml_and_ignores_empty_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            multi = Path(tmpdir) / "bundle.yaml"
            empty = Path(tmpdir) / "empty.yaml"
            comments_only = Path(tmpdir) / "comments.yml"
            multi.write_text(MULTI_DOC_YAML, encoding="utf-8")
            empty.write_text("", encoding="utf-8")
            comments_only.write_text("# just comments\n---\n", encoding="utf-8")

            docs = load_manifests(tmpdir)
            kinds = [d.data["kind"] for d in docs]
            self.assertEqual(kinds, ["Service", "Deployment"])
            self.assertEqual(docs[0].document_index, 0)
            self.assertEqual(docs[1].document_index, 2)

    def test_handles_malformed_yaml_with_warnings_or_strict_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            valid = Path(tmpdir) / "01_valid.yaml"
            broken = Path(tmpdir) / "02_broken.yaml"
            non_dict = Path(tmpdir) / "03_list.yaml"
            valid.write_text(NGINX_DEPLOYMENT_YAML, encoding="utf-8")
            broken.write_text("apiVersion: v1\nkind: [unclosed\n", encoding="utf-8")
            non_dict.write_text("- item1\n- item2\n", encoding="utf-8")

            # Strict single-file loading raises ManifestLoadError
            with self.assertRaises(ManifestLoadError):
                load_yaml_file(broken)
            with self.assertRaises(ManifestLoadError):
                load_manifests(tmpdir, strict=True)

            # Non-strict directory loading loads valid documents and records warnings
            warnings = []
            docs = load_manifests(tmpdir, warnings=warnings)
            self.assertEqual(len(docs), 1)
            self.assertEqual(docs[0].data["metadata"]["name"], "nginx-deployment")
            self.assertEqual(len(warnings), 2)

            report = scan_kubernetes_path(tmpdir)
            self.assertEqual(report.files_scanned, 1)
            self.assertEqual(len(report.warnings), 2)

    def test_uses_safe_load_and_rejects_unsafe_python_tags(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            unsafe = Path(tmpdir) / "unsafe.yaml"
            unsafe.write_text(
                "evil: !!python/object/apply:os.system ['echo pwned']\n",
                encoding="utf-8",
            )
            with self.assertRaises(ManifestLoadError):
                load_yaml_file(unsafe)


if __name__ == "__main__":
    unittest.main()
