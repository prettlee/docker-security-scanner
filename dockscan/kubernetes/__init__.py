"""Static Kubernetes manifest security scanner package."""

from dockscan.kubernetes.aggregator import (
    DEFAULT_K8S_CHECKS,
    scan_kubernetes_path,
    scan_kubernetes_resources,
)
from dockscan.kubernetes.deployment_parser import (
    SUPPORTED_WORKLOAD_KINDS,
    ContainerSpec,
    EnvVarSpec,
    KubernetesResource,
    PodSpec,
    parse_manifests,
    parse_resource,
)
from dockscan.kubernetes.manifest_loader import (
    ManifestDocument,
    ManifestLoadError,
    discover_manifest_files,
    load_manifests,
    load_yaml_file,
)
from dockscan.kubernetes.network_checks import (
    check_missing_network_policies,
    check_network_security,
)
from dockscan.kubernetes.pod_security import check_pod_security
from dockscan.kubernetes.rbac_checks import check_rbac, check_rbac_bindings
from dockscan.kubernetes.resource_checks import check_resource_limits
from dockscan.kubernetes.secret_checks import check_k8s_secrets
from dockscan.kubernetes.security_checks import check_general_security

__all__ = [
    "ContainerSpec",
    "DEFAULT_K8S_CHECKS",
    "EnvVarSpec",
    "KubernetesResource",
    "ManifestDocument",
    "ManifestLoadError",
    "PodSpec",
    "SUPPORTED_WORKLOAD_KINDS",
    "check_general_security",
    "check_k8s_secrets",
    "check_missing_network_policies",
    "check_network_security",
    "check_pod_security",
    "check_rbac",
    "check_rbac_bindings",
    "check_resource_limits",
    "discover_manifest_files",
    "load_manifests",
    "load_yaml_file",
    "parse_manifests",
    "parse_resource",
    "scan_kubernetes_path",
    "scan_kubernetes_resources",
]
