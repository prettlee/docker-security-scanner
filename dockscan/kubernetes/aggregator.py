"""Combine findings across all Kubernetes checks using Dockscan's reporting layer."""

from pathlib import Path
from typing import Callable, Iterable, List, Union

from dockscan.kubernetes.deployment_parser import KubernetesResource, parse_manifests
from dockscan.kubernetes.manifest_loader import load_manifests
from dockscan.kubernetes.network_checks import (
    check_missing_network_policies,
    check_network_security,
)
from dockscan.kubernetes.pod_security import check_pod_security
from dockscan.kubernetes.rbac_checks import check_rbac, check_rbac_bindings
from dockscan.kubernetes.resource_checks import check_resource_limits
from dockscan.kubernetes.secret_checks import check_k8s_secrets
from dockscan.kubernetes.security_checks import check_general_security
from dockscan.models.finding import Finding, ScanReport
from dockscan.reporting import aggregate_findings

K8sCheckFn = Callable[[KubernetesResource], List[Finding]]

DEFAULT_K8S_CHECKS: List[K8sCheckFn] = [
    check_general_security,
    check_pod_security,
    check_network_security,
    check_resource_limits,
    check_k8s_secrets,
    check_rbac,
]


def scan_kubernetes_resources(
    resources: Iterable[KubernetesResource],
    *,
    target: str = "kubernetes",
    files_scanned: int = 0,
    warnings: List[str] = None,
    checks: List[K8sCheckFn] = DEFAULT_K8S_CHECKS,
) -> ScanReport:
    """Run all Kubernetes security checks and return an aggregated `ScanReport`."""
    resource_list = list(resources)
    raw_findings: List[Finding] = []
    for resource in resource_list:
        for check in checks:
            raw_findings.extend(check(resource))

    if check_network_security in checks:
        raw_findings.extend(check_missing_network_policies(resource_list))
    if check_rbac in checks:
        raw_findings.extend(check_rbac_bindings(resource_list))

    return ScanReport(
        target=target,
        image_id="kubernetes-static",
        layers_scanned=len(resource_list),
        files_scanned=files_scanned,
        packages_scanned=0,
        findings=aggregate_findings(raw_findings),
        warnings=list(warnings) if warnings else [],
    )


def scan_kubernetes_path(
    target: Union[str, Path],
    *,
    strict: bool = False,
    checks: List[K8sCheckFn] = DEFAULT_K8S_CHECKS,
) -> ScanReport:
    """Load, parse, and scan Kubernetes YAML manifests at `target`."""
    warnings: List[str] = []
    documents = load_manifests(target, strict=strict, warnings=warnings)
    resources = parse_manifests(documents)
    unique_files = {doc.file_path for doc in documents}
    return scan_kubernetes_resources(
        resources,
        target=str(target),
        files_scanned=len(unique_files),
        warnings=warnings,
        checks=checks,
    )
