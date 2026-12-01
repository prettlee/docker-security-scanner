"""Kubernetes network exposure checks: Services, Ingress, hostNetwork, hostPort, NetworkPolicies."""

from typing import Any, Dict, Iterable, List, Optional, Tuple

from dockscan.kubernetes.deployment_parser import KubernetesResource
from dockscan.models.finding import Finding
from dockscan.reporting import score_confidence

_SENSITIVE_PORTS: Dict[int, str] = {
    22: "SSH",
    2375: "Docker Daemon API",
    1433: "Microsoft SQL Server",
    1521: "Oracle Database",
    3306: "MySQL / MariaDB",
    5432: "PostgreSQL",
    5984: "CouchDB",
    6379: "Redis",
    9042: "Cassandra",
    9200: "Elasticsearch HTTP",
    9300: "Elasticsearch Transport",
    11211: "Memcached",
    27017: "MongoDB",
}

_DATABASE_NAME_HINTS: Tuple[str, ...] = (
    "db",
    "database",
    "postgres",
    "mysql",
    "mariadb",
    "redis",
    "mongo",
    "elastic",
    "cassandra",
    "memcached",
    "sql",
)


def _resource_location(resource: KubernetesResource, suffix: str = "") -> str:
    prefix = f"{resource.file_path}:" if resource.file_path else ""
    base = f"{prefix}{resource.namespace}/{resource.kind}/{resource.name}"
    return f"{base} {suffix}".strip()


def _finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    confidence_score: float,
    location: str,
    evidence: str,
    description: str,
    remediation: str,
    file_path: str,
) -> Finding:
    label, score = score_confidence(detector="config", explicit_score=confidence_score)
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=label,
        confidence_score=score,
        source="kubernetes",
        location=location,
        redacted_secret=evidence,
        description=description,
        remediation=remediation,
        detector="kubernetes",
        category="misconfiguration",
        file_path=file_path or None,
    )


def _service_ports(spec: Dict[str, Any]) -> List[Tuple[int, Optional[int]]]:
    """Return list of `(port, nodePort)` tuples from a Service spec."""
    ports: List[Tuple[int, Optional[int]]] = []
    raw_ports = spec.get("ports")
    if not isinstance(raw_ports, list):
        return ports
    for entry in raw_ports:
        if not isinstance(entry, dict):
            continue
        p = entry.get("port")
        np = entry.get("nodePort")
        if isinstance(p, int):
            ports.append((p, np if isinstance(np, int) else None))
    return ports


def _is_sensitive_service(name: str, ports: List[Tuple[int, Optional[int]]]) -> List[str]:
    reasons: List[str] = []
    for port_num, _ in ports:
        if port_num in _SENSITIVE_PORTS:
            reasons.append(f"port {port_num} ({_SENSITIVE_PORTS[port_num]})")
    lower_name = name.lower()
    if any(hint in lower_name for hint in _DATABASE_NAME_HINTS):
        reasons.append(f"service name '{name}' indicates internal/database workload")
    return reasons


def _check_service_exposure(resource: KubernetesResource) -> List[Finding]:
    if resource.kind != "Service":
        return []
    spec = resource.raw.get("spec")
    if not isinstance(spec, dict):
        return []

    svc_type = str(spec.get("type") or "ClusterIP")
    ports = _service_ports(spec)
    loc = _resource_location(resource)
    sensitive_reasons = _is_sensitive_service(resource.name, ports)

    if svc_type == "NodePort":
        port_summary = ", ".join(
            f"{p} (nodePort={np})" if np else str(p) for p, np in ports
        ) or "(unspecified)"
        if sensitive_reasons:
            return [
                _finding(
                    rule_id="K8S-016",
                    title="Sensitive/database service exposed via NodePort",
                    severity="High",
                    confidence_score=0.90,
                    location=loc,
                    evidence=f"Service type=NodePort, ports=[{port_summary}]",
                    description=(
                        f"Service '{resource.name}' exposes an internal/database workload "
                        f"({'; '.join(sensitive_reasons)}) on every cluster node via NodePort."
                    ),
                    remediation="Change `spec.type` to `ClusterIP` and restrict access with NetworkPolicies.",
                    file_path=resource.file_path,
                )
            ]
        return [
            _finding(
                rule_id="K8S-016",
                title="Service exposed via NodePort",
                severity="Low",
                confidence_score=0.60,
                location=loc,
                evidence=f"Service type=NodePort, ports=[{port_summary}]",
                description=(
                    f"Service '{resource.name}' opens NodePort(s) across cluster nodes. "
                    "Verify that node-level exposure is intended and firewalled."
                ),
                remediation="Prefer `ClusterIP` behind an Ingress controller with TLS where applicable.",
                file_path=resource.file_path,
            )
        ]

    if svc_type == "LoadBalancer":
        source_ranges = spec.get("loadBalancerSourceRanges")
        has_source_ranges = isinstance(source_ranges, list) and len(source_ranges) > 0
        port_summary = ", ".join(str(p) for p, _ in ports) or "(unspecified)"

        if sensitive_reasons:
            severity = "Critical" if not has_source_ranges else "High"
            return [
                _finding(
                    rule_id="K8S-017",
                    title="Sensitive/database service exposed via LoadBalancer",
                    severity=severity,
                    confidence_score=0.95,
                    location=loc,
                    evidence=(
                        f"Service type=LoadBalancer, ports=[{port_summary}], "
                        f"sourceRanges={'configured' if has_source_ranges else 'unrestricted'}"
                    ),
                    description=(
                        f"Service '{resource.name}' exposes an internal/database workload "
                        f"({'; '.join(sensitive_reasons)}) via an external LoadBalancer."
                    ),
                    remediation="Use `ClusterIP` for databases/internal services instead of `LoadBalancer`.",
                    file_path=resource.file_path,
                )
            ]

        if not has_source_ranges:
            return [
                _finding(
                    rule_id="K8S-017",
                    title="LoadBalancer service has unrestricted source IP ranges",
                    severity="Low",
                    confidence_score=0.55,
                    location=loc,
                    evidence=f"Service type=LoadBalancer, ports=[{port_summary}], loadBalancerSourceRanges not set",
                    description=(
                        f"Service '{resource.name}' provisions an external LoadBalancer without "
                        "`loadBalancerSourceRanges` restrictions."
                    ),
                    remediation="Set `spec.loadBalancerSourceRanges` if only trusted CIDR blocks should reach this service.",
                    file_path=resource.file_path,
                )
            ]

    return []


def _check_ingress_exposure(resource: KubernetesResource) -> List[Finding]:
    if resource.kind != "Ingress":
        return []
    spec = resource.raw.get("spec")
    if not isinstance(spec, dict):
        return []

    tls = spec.get("tls")
    has_tls = isinstance(tls, list) and len(tls) > 0
    if has_tls:
        return []

    rules = spec.get("rules")
    hosts: List[str] = []
    if isinstance(rules, list):
        for rule in rules:
            if isinstance(rule, dict) and rule.get("host"):
                hosts.append(str(rule["host"]))

    loc = _resource_location(resource)
    host_info = ", ".join(hosts) if hosts else "*"
    return [
        _finding(
            rule_id="K8S-018",
            title="Ingress exposes public endpoint without TLS",
            severity="High",
            confidence_score=0.90,
            location=loc,
            evidence=f"Ingress hosts=[{host_info}], spec.tls not configured",
            description=(
                f"Ingress '{resource.name}' exposes HTTP traffic ({host_info}) without a `spec.tls` "
                "certificate configuration, allowing plaintext interception."
            ),
            remediation="Configure `spec.tls` with a valid TLS secret and enforce HTTPS redirects.",
            file_path=resource.file_path,
        )
    ]


def _check_workload_network(resource: KubernetesResource) -> List[Finding]:
    if resource.pod_spec is None:
        return []

    findings: List[Finding] = []
    pod_spec = resource.pod_spec

    if pod_spec.host_network:
        findings.append(
            _finding(
                rule_id="K8S-012",
                title="Pod shares host network namespace (hostNetwork: true)",
                severity="High",
                confidence_score=1.0,
                location=_resource_location(resource),
                evidence="spec.hostNetwork = true",
                description=(
                    "Sharing the host network exposes host interfaces and bypasses Kubernetes NetworkPolicies."
                ),
                remediation="Set `hostNetwork: false` unless strictly required for CNI/node networking.",
                file_path=resource.file_path,
            )
        )

    for container in pod_spec.all_containers:
        if not container.host_ports:
            continue
        role = "initContainer" if container.is_init_container else "container"
        loc = _resource_location(resource, f"({role}: {container.name})")
        has_sensitive = any(
            p in _SENSITIVE_PORTS or p < 1024 for p in container.host_ports
        )
        findings.append(
            _finding(
                rule_id="K8S-015",
                title="Container binds directly to hostPort",
                severity="High" if has_sensitive else "Medium",
                confidence_score=0.95,
                location=loc,
                evidence=f"ports[].hostPort = {container.host_ports}",
                description=(
                    f"Container '{container.name}' binds directly to node hostPort(s) {container.host_ports}, "
                    "bypassing Service abstractions and exposing node ports."
                ),
                remediation="Remove `hostPort` and expose the workload through a Kubernetes `Service`.",
                file_path=resource.file_path,
            )
        )

    return findings


def _network_policy_selects_workload(
    policy: KubernetesResource, workload: KubernetesResource
) -> bool:
    if policy.namespace != workload.namespace or workload.pod_spec is None:
        return False
    spec = policy.raw.get("spec")
    if not isinstance(spec, dict):
        return False
    pod_selector = spec.get("podSelector")
    if not isinstance(pod_selector, dict):
        return False
    match_labels = pod_selector.get("matchLabels")
    # Empty podSelector ({} or no matchLabels) selects all pods in the namespace.
    if not match_labels:
        return True
    if not isinstance(match_labels, dict):
        return False
    workload_labels = workload.pod_spec.labels
    return all(
        workload_labels.get(str(k)) == str(v) for k, v in match_labels.items()
    )


def check_missing_network_policies(
    resources: Iterable[KubernetesResource],
) -> List[Finding]:
    """K8S-019: Flag workload resources not covered by any NetworkPolicy in their namespace."""
    resource_list = list(resources)
    policies = [r for r in resource_list if r.kind == "NetworkPolicy"]
    findings: List[Finding] = []

    for resource in resource_list:
        if resource.pod_spec is None:
            continue
        if any(_network_policy_selects_workload(np, resource) for np in policies):
            continue

        findings.append(
            _finding(
                rule_id="K8S-019",
                title="Workload has no matching NetworkPolicy",
                severity="Medium",
                confidence_score=0.75,
                location=_resource_location(resource),
                evidence=f"No NetworkPolicy selects {resource.namespace}/{resource.kind}/{resource.name}",
                description=(
                    f"{resource.kind} '{resource.name}' in namespace '{resource.namespace}' has no "
                    "NetworkPolicy restricting ingress/egress traffic."
                ),
                remediation="Define a `NetworkPolicy` (starting with default-deny) selecting this workload's labels.",
                file_path=resource.file_path,
            )
        )

    return findings


def check_network_security(resource: KubernetesResource) -> List[Finding]:
    """Identify dangerous network exposure in Services, Ingresses, and workloads."""
    findings: List[Finding] = []
    findings.extend(_check_service_exposure(resource))
    findings.extend(_check_ingress_exposure(resource))
    findings.extend(_check_workload_network(resource))
    return findings
