"""Unit tests for Kubernetes Step 3: normalized workload & deployment parser."""

import tempfile
import unittest
from pathlib import Path

from dockscan.kubernetes import (
    SUPPORTED_WORKLOAD_KINDS,
    load_manifests,
    parse_manifests,
)

WORKLOAD_BUNDLE_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web-api
  namespace: production
spec:
  replicas: 2
  template:
    spec:
      serviceAccountName: web-api-sa
      automountServiceAccountToken: false
      hostNetwork: true
      securityContext:
        runAsNonRoot: true
        runAsUser: 1000
      volumes:
        - name: host-logs
          hostPath:
            path: /var/log
      initContainers:
        - name: init-db
          image: busybox:1.36
      containers:
        - name: api
          image: myrepo/api:1.2.3
          ports:
            - containerPort: 8080
              hostPort: 80
          env:
            - name: DB_PASSWORD
              value: supersecret
            - name: API_TOKEN
              valueFrom:
                secretKeyRef:
                  name: api-secrets
                  key: token
          volumeMounts:
            - name: host-logs
              mountPath: /logs
          securityContext:
            privileged: false
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: "100m"
              memory: "128Mi"
            limits:
              cpu: "500m"
              memory: "512Mi"
---
apiVersion: v1
kind: Pod
metadata:
  name: standalone-pod
spec:
  containers:
    - name: worker
      image: python:3.11-slim
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: postgres-sts
spec:
  template:
    spec:
      containers:
        - name: postgres
          image: postgres:16
          ports:
            - containerPort: 5432
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: node-agent
spec:
  template:
    spec:
      hostPID: true
      containers:
        - name: agent
          image: agent:1.0
---
apiVersion: v1
kind: Service
metadata:
  name: web-svc
spec:
  ports:
    - port: 80
""".strip()


class DeploymentParserTests(unittest.TestCase):
    def test_parses_deployment_pod_statefulset_and_daemonset_uniformly(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "workloads.yaml"
            manifest.write_text(WORKLOAD_BUNDLE_YAML, encoding="utf-8")

            docs = load_manifests(manifest)
            resources = parse_manifests(docs)

        self.assertEqual(len(resources), 5)
        self.assertEqual(
            SUPPORTED_WORKLOAD_KINDS,
            frozenset({"Deployment", "Pod", "StatefulSet", "DaemonSet"}),
        )

        deploy, pod, sts, ds, svc = resources

        # Deployment
        self.assertEqual(deploy.kind, "Deployment")
        self.assertEqual(deploy.name, "web-api")
        self.assertEqual(deploy.namespace, "production")
        assert deploy.pod_spec is not None
        self.assertEqual(deploy.pod_spec.service_account_name, "web-api-sa")
        self.assertFalse(deploy.pod_spec.automount_service_account_token)
        self.assertTrue(deploy.pod_spec.host_network)
        self.assertEqual(deploy.pod_spec.security_context["runAsUser"], 1000)
        self.assertEqual(len(deploy.pod_spec.volumes), 1)
        self.assertEqual(len(deploy.pod_spec.init_containers), 1)
        self.assertTrue(deploy.pod_spec.init_containers[0].is_init_container)
        self.assertEqual(len(deploy.pod_spec.all_containers), 2)

        api = deploy.pod_spec.containers[0]
        self.assertEqual(api.name, "api")
        self.assertEqual(api.image, "myrepo/api:1.2.3")
        self.assertEqual(api.ports, [8080])
        self.assertEqual(api.host_ports, [80])
        self.assertEqual(api.env, {"DB_PASSWORD": "supersecret"})
        self.assertEqual(len(api.env_vars), 2)
        self.assertTrue(api.env_vars[0].has_literal_value)
        self.assertFalse(api.env_vars[1].has_literal_value)
        self.assertEqual(api.volume_mounts[0]["mountPath"], "/logs")
        self.assertEqual(api.security_context["capabilities"]["drop"], ["ALL"])
        self.assertEqual(api.resources["limits"]["cpu"], "500m")
        self.assertEqual(api.resources["requests"]["memory"], "128Mi")

        # Pod (spec directly under pod["spec"])
        self.assertEqual(pod.namespace, "default")
        assert pod.pod_spec is not None
        self.assertEqual(pod.pod_spec.containers[0].name, "worker")

        # StatefulSet
        assert sts.pod_spec is not None
        self.assertEqual(sts.pod_spec.containers[0].ports, [5432])

        # DaemonSet
        assert ds.pod_spec is not None
        self.assertTrue(ds.pod_spec.host_pid)
        self.assertEqual(ds.pod_spec.containers[0].name, "agent")

        # Non-workload Service has pod_spec=None
        self.assertEqual(svc.kind, "Service")
        self.assertIsNone(svc.pod_spec)


if __name__ == "__main__":
    unittest.main()
