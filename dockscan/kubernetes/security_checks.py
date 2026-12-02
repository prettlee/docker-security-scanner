"""General Kubernetes configuration checks: image tags, pull policy, probes, service accounts."""

from typing import List, Optional

from dockscan.kubernetes.deployment_parser import ContainerSpec, KubernetesResource, PodSpec
from dockscan.models.finding import Finding
from dockscan.reporting import score_confidence


def _resource_location(
    resource: KubernetesResource, container: Optional[ContainerSpec] = None
) -> str:
    prefix = f"{resource.file_path}:" if resource.file_path else ""
    base = f"{prefix}{resource.namespace}/{resource.kind}/{resource.name}"
    if container is not None:
        role = "initContainer" if container.is_init_container else "container"
        return f"{base} ({role}: {container.name})"
    return base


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


def _check_image_and_pull_policy(
    resource: KubernetesResource, container: ContainerSpec
) -> List[Finding]:
    findings: List[Finding] = []
    image = container.image.strip()
    if not image:
        return findings

    loc = _resource_location(resource, container)
    is_digest_pinned = "@sha256:" in image or "@sha512:" in image
    if is_digest_pinned:
        return findings

    last_segment = image.rsplit("/", 1)[-1]
    has_tag = ":" in last_segment
    tag = last_segment.split(":", 1)[1] if has_tag else ""

    if has_tag and tag.lower() == "latest":
        findings.append(
            _finding(
                rule_id="K8S-024",
                title="Container image uses mutable ':latest' tag",
                severity="High",
                confidence_score=1.0,
                location=loc,
                evidence=f"image = {image}",
                description=(
                    f"Container '{container.name}' references '{image}' using ':latest', "
                    "making deployments unpredictable and harder to roll back or audit."
                ),
                remediation="Pin an explicit immutable version tag and/or `@sha256:` digest.",
                file_path=resource.file_path,
            )
        )
    elif not has_tag:
        findings.append(
            _finding(
                rule_id="K8S-024",
                title="Container image omits tag (defaults to ':latest')",
                severity="Medium",
                confidence_score=0.95,
                location=loc,
                evidence=f"image = {image}",
                description=(
                    f"Container '{container.name}' omits an image tag on '{image}', "
                    "causing Kubernetes to resolve ':latest' implicitly."
                ),
                remediation="Specify an explicit immutable tag or `@sha256:` digest.",
                file_path=resource.file_path,
            )
        )

    pull_policy = container.image_pull_policy
    if pull_policy != "Always":
        findings.append(
            _finding(
                rule_id="K8S-025",
                title="imagePullPolicy is not set to Always for non-digest image",
                severity="Low",
                confidence_score=0.70,
                location=loc,
                evidence=(
                    f"imagePullPolicy = {pull_policy}"
                    if pull_policy
                    else "imagePullPolicy is not set"
                ),
                description=(
                    f"Container '{container.name}' uses a tag-based image ('{image}') without "
                    "`imagePullPolicy: Always`, which can reuse stale or cached node images."
                ),
                remediation="Set `imagePullPolicy: Always` or pin the image by `@sha256:` digest.",
                file_path=resource.file_path,
            )
        )

    return findings


def _check_health_probes(
    resource: KubernetesResource, container: ContainerSpec
) -> List[Finding]:
    # Init containers run to completion and do not support liveness/readiness probes.
    if container.is_init_container:
        return []

    loc = _resource_location(resource, container)
    has_liveness = container.has_liveness_probe
    has_readiness = container.has_readiness_probe

    if not has_liveness and not has_readiness:
        return [
            _finding(
                rule_id="K8S-026",
                title="Container has no livenessProbe or readinessProbe",
                severity="Medium",
                confidence_score=0.90,
                location=loc,
                evidence="livenessProbe and readinessProbe are not set",
                description=(
                    f"Container '{container.name}' defines neither a `livenessProbe` nor a "
                    "`readinessProbe`, preventing Kubernetes from detecting hung or unready pods."
                ),
                remediation="Configure both `livenessProbe` and `readinessProbe`.",
                file_path=resource.file_path,
            )
        ]

    missing: List[str] = []
    if not has_liveness:
        missing.append("livenessProbe")
    if not has_readiness:
        missing.append("readinessProbe")
    if missing:
        return [
            _finding(
                rule_id="K8S-026",
                title=f"Container missing {', '.join(missing)}",
                severity="Low",
                confidence_score=0.75,
                location=loc,
                evidence=f"Missing {', '.join(missing)}",
                description=(
                    f"Container '{container.name}' is missing `{', '.join(missing)}`, reducing "
                    "Kubernetes rollout and recovery reliability."
                ),
                remediation=f"Add a `{missing[0]}` to container '{container.name}'.",
                file_path=resource.file_path,
            )
        ]

    return []


def _check_service_account(resource: KubernetesResource, pod_spec: PodSpec) -> List[Finding]:
    findings: List[Finding] = []
    loc = _resource_location(resource)

    sa_name = pod_spec.service_account_name.strip()
    if not sa_name or sa_name == "default":
        findings.append(
            _finding(
                rule_id="K8S-027",
                title="Workload uses default or unspecified ServiceAccount",
                severity="Medium",
                confidence_score=0.85,
                location=loc,
                evidence=(
                    "serviceAccountName = default"
                    if sa_name == "default"
                    else "serviceAccountName is not set (uses default)"
                ),
                description=(
                    f"{resource.kind} '{resource.name}' relies on the namespace `default` "
                    "ServiceAccount rather than a dedicated least-privilege ServiceAccount."
                ),
                remediation="Create a dedicated `ServiceAccount` with minimal RBAC permissions and assign `serviceAccountName`.",
                file_path=resource.file_path,
            )
        )

    automount = pod_spec.automount_service_account_token
    if automount is True:
        findings.append(
            _finding(
                rule_id="K8S-028",
                title="ServiceAccount token automounting explicitly enabled",
                severity="Medium",
                confidence_score=0.90,
                location=loc,
                evidence="spec.automountServiceAccountToken = true",
                description=(
                    "Automatically mounting ServiceAccount tokens exposes Kubernetes API credentials "
                    "inside pods even when the workload does not call the Kubernetes API."
                ),
                remediation="Set `automountServiceAccountToken: false` unless API access is required.",
                file_path=resource.file_path,
            )
        )
    elif automount is None:
        findings.append(
            _finding(
                rule_id="K8S-028",
                title="ServiceAccount token automounting not disabled",
                severity="Low",
                confidence_score=0.65,
                location=loc,
                evidence="spec.automountServiceAccountToken is not set (defaults to true)",
                description=(
                    "Omitting `automountServiceAccountToken: false` mounts a ServiceAccount JWT into "
                    "the pod by default."
                ),
                remediation="Set `automountServiceAccountToken: false` on pods that do not interact with the Kubernetes API.",
                file_path=resource.file_path,
            )
        )

    return findings


def check_general_security(resource: KubernetesResource) -> List[Finding]:
    """Run image tag, pull policy, probe, and ServiceAccount hardening checks."""
    if resource.pod_spec is None:
        return []

    findings: List[Finding] = []
    findings.extend(_check_service_account(resource, resource.pod_spec))
    for container in resource.pod_spec.all_containers:
        findings.extend(_check_image_and_pull_policy(resource, container))
        findings.extend(_check_health_probes(resource, container))
    return findings
