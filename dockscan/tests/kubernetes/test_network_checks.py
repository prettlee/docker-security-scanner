"""Unit tests for Kubernetes Step 5: network and exposure checks."""

import tempfile
import unittest
from pathlib import Path

from dockscan.kubernetes import check_network_security, scan_kubernetes_path

DATABASE_NODEPORT_YAML = """
apiVersion: v1
kind: Service
metadata:
  name: database
spec:
  type: NodePort
  ports:
    - port: 5432
      targetPort: 5432
      nodePort: 30001
---
apiVersion: v1
kind: Service
metadata:
  name: public-web
spec:
  type: NodePort
  ports:
    - port: 8080
      nodePort: 30080
---
apiVersion: v1
kind: Service
metadata:
  name: redis-lb
spec:
  type: LoadBalancer
  ports:
    - port: 6379
---
apiVersion: v1
kind: Service
metadata:
  name: restricted-web-lb
spec:
  type: LoadBalancer
  loadBalancerSourceRanges:
    - 10.0.0.0/8
  ports:
    - port: 443
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: web-ingress
spec:
  rules:
    - host: app.example.com
---
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: tls-ingress
spec:
  tls:
    - hosts:
        - secure.example.com
      secretName: tls-cert
  rules:
    - host: secure.example.com
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: host-exposed-app
spec:
  template:
    metadata:
      labels:
        app: host-exposed
    spec:
      hostNetwork: true
      containers:
        - name: web
          image: nginx:1.25
          ports:
            - containerPort: 80
              hostPort: 80
""".strip()

ISOLATED_WITH_NETWORKPOLICY_YAML = """
apiVersion: apps/v1
kind: Deployment
metadata:
  name: isolated-web
  namespace: prod
spec:
  template:
    metadata:
      labels:
        app: isolated-web
    spec:
      containers:
        - name: web
          image: nginx:1.25
          ports:
            - containerPort: 8080
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-web
  namespace: prod
spec:
  podSelector:
    matchLabels:
      app: isolated-web
""".strip()


class NetworkChecksTests(unittest.TestCase):
    def test_detects_context_aware_nodeport_loadbalancer_ingress_hostnet_hostport_and_missing_netpol(
        self,
    ) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "network.yaml"
            manifest.write_text(DATABASE_NODEPORT_YAML, encoding="utf-8")
            report = scan_kubernetes_path(manifest)

        rule_ids = {f.rule_id for f in report.findings}
        for expected in ("K8S-012", "K8S-015", "K8S-016", "K8S-017", "K8S-018", "K8S-019"):
            self.assertIn(expected, rule_ids)

        # Context-aware NodePort: database=High vs public-web=Low
        nodeports = {
            f.location: f.severity for f in report.findings if f.rule_id == "K8S-016"
        }
        self.assertEqual(
            nodeports[f"{manifest}:default/Service/database"], "High"
        )
        self.assertEqual(
            nodeports[f"{manifest}:default/Service/public-web"], "Low"
        )

        # Context-aware LoadBalancer: redis-lb=Critical, restricted-web-lb not flagged
        lbs = [f for f in report.findings if f.rule_id == "K8S-017"]
        self.assertEqual(len(lbs), 1)
        self.assertEqual(lbs[0].severity, "Critical")

        # Ingress without TLS flagged; TLS-enabled Ingress not flagged
        ingresses = [f for f in report.findings if f.rule_id == "K8S-018"]
        self.assertEqual(len(ingresses), 1)
        self.assertIn("web-ingress", ingresses[0].location)

    def test_matching_network_policy_satisfies_isolation_check(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            manifest = Path(tmpdir) / "isolated.yaml"
            manifest.write_text(ISOLATED_WITH_NETWORKPOLICY_YAML, encoding="utf-8")
            report = scan_kubernetes_path(
                manifest, checks=[check_network_security]
            )

        self.assertEqual(report.findings, [])


if __name__ == "__main__":
    unittest.main()
