"""Kubernetes resource models and workload parser for Pod, Deployment, StatefulSet, DaemonSet."""

from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional

from dockscan.kubernetes.manifest_loader import ManifestDocument

SUPPORTED_WORKLOAD_KINDS = frozenset(
    {
        "Deployment",
        "Pod",
        "StatefulSet",
        "DaemonSet",
    }
)


@dataclass(frozen=True)
class EnvVarSpec:
    """Represents one container environment variable entry."""

    name: str
    value: Optional[str] = None
    value_from: Optional[Dict[str, Any]] = None

    @property
    def has_literal_value(self) -> bool:
        """Return True when the env var embeds a direct literal `value`."""
        return self.value is not None


@dataclass(frozen=True)
class ContainerSpec:
    """Normalized container configuration extracted from a Kubernetes workload."""

    name: str
    image: str = ""
    ports: List[int] = field(default_factory=list)
    host_ports: List[int] = field(default_factory=list)
    env: Dict[str, str] = field(default_factory=dict)
    env_vars: List[EnvVarSpec] = field(default_factory=list)
    security_context: Dict[str, Any] = field(default_factory=dict)
    resources: Dict[str, Any] = field(default_factory=dict)
    volume_mounts: List[Dict[str, Any]] = field(default_factory=list)
    command: List[str] = field(default_factory=list)
    args: List[str] = field(default_factory=list)
    image_pull_policy: str = ""
    has_liveness_probe: bool = False
    has_readiness_probe: bool = False
    is_init_container: bool = False


@dataclass
class PodSpec:
    """Normalized pod-level spec extracted from Pod/Deployment/StatefulSet/DaemonSet."""

    containers: List[ContainerSpec] = field(default_factory=list)
    init_containers: List[ContainerSpec] = field(default_factory=list)
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)
    security_context: Dict[str, Any] = field(default_factory=dict)
    volumes: List[Dict[str, Any]] = field(default_factory=list)
    host_network: bool = False
    host_pid: bool = False
    host_ipc: bool = False
    share_process_namespace: bool = False
    service_account_name: str = ""
    automount_service_account_token: Optional[bool] = None

    @property
    def all_containers(self) -> List[ContainerSpec]:
        """Return regular containers followed by init containers."""
        return [*self.containers, *self.init_containers]


@dataclass
class KubernetesResource:
    """Normalized Kubernetes manifest resource ready for security checks."""

    kind: str
    name: str
    namespace: str = "default"
    api_version: str = ""
    file_path: str = ""
    document_index: int = 0
    labels: Dict[str, str] = field(default_factory=dict)
    annotations: Dict[str, str] = field(default_factory=dict)
    pod_spec: Optional[PodSpec] = None
    raw: Dict[str, Any] = field(default_factory=dict)


def _as_dict(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _as_list(value: Any) -> List[Any]:
    return value if isinstance(value, list) else []


def _parse_ports(raw_ports: Any) -> tuple[List[int], List[int]]:
    container_ports: List[int] = []
    host_ports: List[int] = []
    for entry in _as_list(raw_ports):
        if not isinstance(entry, dict):
            continue
        c_port = entry.get("containerPort")
        if isinstance(c_port, int):
            container_ports.append(c_port)
        h_port = entry.get("hostPort")
        if isinstance(h_port, int):
            host_ports.append(h_port)
    return container_ports, host_ports


def _parse_env(raw_env: Any) -> tuple[Dict[str, str], List[EnvVarSpec]]:
    env_map: Dict[str, str] = {}
    env_vars: List[EnvVarSpec] = []
    for entry in _as_list(raw_env):
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        has_val = "value" in entry and entry.get("value") is not None
        literal_val = str(entry["value"]) if has_val else None
        value_from = _as_dict(entry.get("valueFrom")) or None
        if literal_val is not None:
            env_map[name] = literal_val
        env_vars.append(
            EnvVarSpec(name=name, value=literal_val, value_from=value_from)
        )
    return env_map, env_vars


def _parse_container(raw_container: Any, *, is_init: bool = False) -> Optional[ContainerSpec]:
    if not isinstance(raw_container, dict):
        return None
    ports, host_ports = _parse_ports(raw_container.get("ports"))
    env_map, env_vars = _parse_env(raw_container.get("env"))
    mounts = [m for m in _as_list(raw_container.get("volumeMounts")) if isinstance(m, dict)]

    raw_resources = _as_dict(raw_container.get("resources"))
    resources = {
        "requests": _as_dict(raw_resources.get("requests")),
        "limits": _as_dict(raw_resources.get("limits")),
    }

    return ContainerSpec(
        name=str(raw_container.get("name") or "(unnamed)"),
        image=str(raw_container.get("image") or ""),
        ports=ports,
        host_ports=host_ports,
        env=env_map,
        env_vars=env_vars,
        security_context=_as_dict(raw_container.get("securityContext")),
        resources=resources,
        volume_mounts=mounts,
        command=[str(x) for x in _as_list(raw_container.get("command"))],
        args=[str(x) for x in _as_list(raw_container.get("args"))],
        image_pull_policy=str(raw_container.get("imagePullPolicy") or ""),
        has_liveness_probe=isinstance(raw_container.get("livenessProbe"), dict),
        has_readiness_probe=isinstance(raw_container.get("readinessProbe"), dict),
        is_init_container=is_init,
    )


def _str_dict(raw: Any) -> Dict[str, str]:
    return {str(k): str(v) for k, v in _as_dict(raw).items()}


def _extract_pod_spec_and_meta(
    kind: str, data: Dict[str, Any]
) -> tuple[Optional[Dict[str, Any]], Dict[str, str], Dict[str, str]]:
    """Locate PodSpec, pod labels, and pod annotations for supported workload kinds."""
    spec = _as_dict(data.get("spec"))
    if kind == "Pod":
        meta = _as_dict(data.get("metadata"))
        return (spec if spec else None), _str_dict(meta.get("labels")), _str_dict(meta.get("annotations"))
    if kind in ("Deployment", "StatefulSet", "DaemonSet"):
        template = _as_dict(spec.get("template"))
        tmpl_meta = _as_dict(template.get("metadata"))
        pod_spec = _as_dict(template.get("spec"))
        return (
            (pod_spec if pod_spec else None),
            _str_dict(tmpl_meta.get("labels")),
            _str_dict(tmpl_meta.get("annotations")),
        )
    return None, {}, {}


def _parse_pod_spec(
    raw_pod_spec: Dict[str, Any],
    labels: Optional[Dict[str, str]] = None,
    annotations: Optional[Dict[str, str]] = None,
) -> PodSpec:
    containers = [
        c
        for item in _as_list(raw_pod_spec.get("containers"))
        if (c := _parse_container(item, is_init=False)) is not None
    ]
    init_containers = [
        c
        for item in _as_list(raw_pod_spec.get("initContainers"))
        if (c := _parse_container(item, is_init=True)) is not None
    ]
    volumes = [v for v in _as_list(raw_pod_spec.get("volumes")) if isinstance(v, dict)]

    sa_name = str(
        raw_pod_spec.get("serviceAccountName")
        or raw_pod_spec.get("serviceAccount")
        or ""
    )
    automount = raw_pod_spec.get("automountServiceAccountToken")
    automount_val = bool(automount) if isinstance(automount, bool) else None

    return PodSpec(
        containers=containers,
        init_containers=init_containers,
        labels=dict(labels) if labels else {},
        annotations=dict(annotations) if annotations else {},
        security_context=_as_dict(raw_pod_spec.get("securityContext")),
        volumes=volumes,
        host_network=bool(raw_pod_spec.get("hostNetwork", False)),
        host_pid=bool(raw_pod_spec.get("hostPID", False)),
        host_ipc=bool(raw_pod_spec.get("hostIPC", False)),
        share_process_namespace=bool(raw_pod_spec.get("shareProcessNamespace", False)),
        service_account_name=sa_name,
        automount_service_account_token=automount_val,
    )


def parse_resource(document: ManifestDocument) -> Optional[KubernetesResource]:
    """Parse a single `ManifestDocument` into a normalized `KubernetesResource`."""
    data = document.data
    if not isinstance(data, dict) or not data.get("kind"):
        return None

    kind = str(data.get("kind"))
    metadata = _as_dict(data.get("metadata"))
    raw_pod_spec, pod_labels, pod_annotations = _extract_pod_spec_and_meta(kind, data)
    pod_spec = (
        _parse_pod_spec(raw_pod_spec, labels=pod_labels, annotations=pod_annotations)
        if raw_pod_spec is not None
        else None
    )

    return KubernetesResource(
        kind=kind,
        name=str(metadata.get("name") or "(unnamed)"),
        namespace=str(metadata.get("namespace") or "default"),
        api_version=str(data.get("apiVersion") or ""),
        file_path=document.file_path,
        document_index=document.document_index,
        labels=_str_dict(metadata.get("labels")),
        annotations=_str_dict(metadata.get("annotations")),
        pod_spec=pod_spec,
        raw=data,
    )


def parse_manifests(documents: Iterable[ManifestDocument]) -> List[KubernetesResource]:
    """Parse all loaded `ManifestDocument` objects into `KubernetesResource` items."""
    resources: List[KubernetesResource] = []
    for doc in documents:
        resource = parse_resource(doc)
        if resource is not None:
            resources.append(resource)
    return resources
