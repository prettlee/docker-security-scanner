"""Kubernetes CPU and memory resource request and limit checks."""

from typing import List

from dockscan.kubernetes.deployment_parser import ContainerSpec, KubernetesResource
from dockscan.models.finding import Finding
from dockscan.reporting import score_confidence


def _container_location(resource: KubernetesResource, container: ContainerSpec) -> str:
    prefix = f"{resource.file_path}:" if resource.file_path else ""
    role = "initContainer" if container.is_init_container else "container"
    return f"{prefix}{resource.namespace}/{resource.kind}/{resource.name} ({role}: {container.name})"


def _finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    location: str,
    evidence: str,
    description: str,
    remediation: str,
    file_path: str,
) -> Finding:
    label, score = score_confidence(detector="config", explicit_score=0.90)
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


def check_resource_limits(resource: KubernetesResource) -> List[Finding]:
    """Check CPU and memory limits and requests separately for each container."""
    if resource.pod_spec is None:
        return []

    findings: List[Finding] = []
    for container in resource.pod_spec.all_containers:
        loc = _container_location(resource, container)
        limits = container.resources.get("limits") or {}
        requests = container.resources.get("requests") or {}

        if not limits.get("cpu"):
            findings.append(
                _finding(
                    rule_id="K8S-020",
                    title="Missing CPU limit",
                    severity="Medium",
                    location=loc,
                    evidence="resources.limits.cpu is not set",
                    description=(
                        f"Container '{container.name}' has no CPU limit, allowing a CPU spike "
                        "to starve co-located workloads on the node."
                    ),
                    remediation="Set `resources.limits.cpu` (e.g. `500m`) on the container.",
                    file_path=resource.file_path,
                )
            )

        if not limits.get("memory"):
            findings.append(
                _finding(
                    rule_id="K8S-021",
                    title="Missing memory limit",
                    severity="Medium",
                    location=loc,
                    evidence="resources.limits.memory is not set",
                    description=(
                        f"Container '{container.name}' has no memory limit, risking node-wide "
                        "out-of-memory (OOM) disruption if memory usage grows unbounded."
                    ),
                    remediation="Set `resources.limits.memory` (e.g. `512Mi`) on the container.",
                    file_path=resource.file_path,
                )
            )

        if not requests.get("cpu"):
            findings.append(
                _finding(
                    rule_id="K8S-022",
                    title="Missing CPU request",
                    severity="Low",
                    location=loc,
                    evidence="resources.requests.cpu is not set",
                    description=(
                        f"Container '{container.name}' has no CPU request, preventing the scheduler "
                        "from reserving guaranteed minimum CPU capacity."
                    ),
                    remediation="Set `resources.requests.cpu` (e.g. `100m`) on the container.",
                    file_path=resource.file_path,
                )
            )

        if not requests.get("memory"):
            findings.append(
                _finding(
                    rule_id="K8S-023",
                    title="Missing memory request",
                    severity="Low",
                    location=loc,
                    evidence="resources.requests.memory is not set",
                    description=(
                        f"Container '{container.name}' has no memory request, placing it in a lower "
                        "QoS class that is prioritized for eviction under memory pressure."
                    ),
                    remediation="Set `resources.requests.memory` (e.g. `128Mi`) on the container.",
                    file_path=resource.file_path,
                )
            )

    return findings
