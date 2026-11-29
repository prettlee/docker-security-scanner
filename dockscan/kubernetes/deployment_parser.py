"""Kubernetes resource models and workload parser interfaces."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from dockscan.kubernetes.manifest_loader import ManifestDocument


@dataclass(frozen=True)
class ContainerSpec:
    """Normalized container configuration extracted from a Kubernetes workload."""

    name: str
    image: str = ""
    ports: List[int] = field(default_factory=list)
    host_ports: List[int] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    security_context: Dict[str, Any] = field(default_factory=dict)
    resources: Dict[str, Any] = field(default_factory=dict)
    volume_mounts: List[Dict[str, Any]] = field(default_factory=list)
    is_init_container: bool = False


@dataclass
class PodSpec:
    """Normalized pod-level spec extracted from Pod/Deployment/DaemonSet/StatefulSet/Job."""

    containers: List[ContainerSpec] = field(default_factory=list)
    init_containers: List[ContainerSpec] = field(default_factory=list)
    security_context: Dict[str, Any] = field(default_factory=dict)
    volumes: List[Dict[str, Any]] = field(default_factory=list)
    host_network: bool = False
    host_pid: bool = False
    host_ipc: bool = False
    automount_service_account_token: Optional[bool] = None


@dataclass
class KubernetesResource:
    """Normalized Kubernetes manifest resource ready for security checks."""

    kind: str
    name: str
    namespace: str = "default"
    api_version: str = ""
    file_path: str = ""
    document_index: int = 0
    pod_spec: Optional[PodSpec] = None
    raw: Dict[str, Any] = field(default_factory=dict)


def parse_resource(document: ManifestDocument) -> Optional[KubernetesResource]:
    """Parse a single `ManifestDocument` into a `KubernetesResource` (expanded in Step 2)."""
    data = document.data
    if not isinstance(data, dict) or not data.get("kind"):
        return None
    metadata = data.get("metadata") or {}
    return KubernetesResource(
        kind=str(data.get("kind")),
        name=str(metadata.get("name") or "(unnamed)"),
        namespace=str(metadata.get("namespace") or "default"),
        api_version=str(data.get("apiVersion") or ""),
        file_path=document.file_path,
        document_index=document.document_index,
        raw=data,
    )


def parse_manifests(documents: List[ManifestDocument]) -> List[KubernetesResource]:
    """Parse all loaded `ManifestDocument` objects into `KubernetesResource` items."""
    resources: List[KubernetesResource] = []
    for doc in documents:
        resource = parse_resource(doc)
        if resource is not None:
            resources.append(resource)
    return resources
