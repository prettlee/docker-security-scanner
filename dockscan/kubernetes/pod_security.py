"""Pod and container security checks: privilege, identity, capabilities, filesystem, namespaces."""

from typing import Any, Dict, List, Optional, Tuple

from dockscan.kubernetes.deployment_parser import ContainerSpec, KubernetesResource, PodSpec
from dockscan.models.finding import Finding
from dockscan.reporting import score_confidence

_CRITICAL_CAPABILITIES = frozenset({"ALL", "SYS_ADMIN"})
_DANGEROUS_CAPABILITIES = frozenset(
    {
        "NET_ADMIN",
        "SYS_PTRACE",
        "SYS_MODULE",
        "DAC_OVERRIDE",
        "DAC_READ_SEARCH",
        "SETUID",
        "SETGID",
        "NET_RAW",
        "SYS_CHROOT",
        "SYS_RAWIO",
        "BPF",
        "PERFMON",
    }
)

_CRITICAL_HOST_PATHS = frozenset({"/", "/var/run/docker.sock", "/run/docker.sock"})
_SENSITIVE_HOST_PATH_PREFIXES: Tuple[str, ...] = (
    "/etc",
    "/proc",
    "/sys",
    "/dev",
    "/root",
    "/boot",
    "/var/run/docker.sock",
    "/run/docker.sock",
    "/var/lib/kubelet",
    "/var/lib/docker",
    "/var/log",
)


def _resource_location(resource: KubernetesResource, container: Optional[ContainerSpec] = None) -> str:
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


def _effective_sc_value(
    container_sc: Dict[str, Any], pod_sc: Dict[str, Any], key: str
) -> Tuple[Any, str]:
    """Return `(value, scope)` where container securityContext overrides pod securityContext."""
    if key in container_sc and container_sc[key] is not None:
        return container_sc[key], "container"
    if key in pod_sc and pod_sc[key] is not None:
        return pod_sc[key], "pod"
    return None, "missing"


def _check_container_privilege_and_identity(
    resource: KubernetesResource, pod_spec: PodSpec, container: ContainerSpec
) -> List[Finding]:
    findings: List[Finding] = []
    loc = _resource_location(resource, container)
    c_sc = container.security_context
    p_sc = pod_spec.security_context

    # 1. Privileged container
    if c_sc.get("privileged") is True:
        findings.append(
            _finding(
                rule_id="K8S-001",
                title="Privileged container enabled",
                severity="Critical",
                confidence_score=1.0,
                location=loc,
                evidence="securityContext.privileged = true",
                description=(
                    f"Container '{container.name}' runs in privileged mode, giving it full "
                    "host kernel capabilities and direct access to host devices."
                ),
                remediation="Set `securityContext.privileged: false` or remove privileged mode.",
                file_path=resource.file_path,
            )
        )

    # 2. Explicit runAsUser: 0 vs missing runAsNonRoot: true
    run_as_user, user_scope = _effective_sc_value(c_sc, p_sc, "runAsUser")
    if run_as_user == 0:
        findings.append(
            _finding(
                rule_id="K8S-002",
                title="Container explicitly runs as root (UID 0)",
                severity="High",
                confidence_score=1.0,
                location=loc,
                evidence=f"{user_scope}.securityContext.runAsUser = 0",
                description=(
                    f"Container '{container.name}' is explicitly configured with `runAsUser: 0`, "
                    "executing processes as root inside the container."
                ),
                remediation="Set a non-zero `runAsUser` (e.g. `10001`) and `runAsNonRoot: true`.",
                file_path=resource.file_path,
            )
        )

    run_as_non_root, non_root_scope = _effective_sc_value(c_sc, p_sc, "runAsNonRoot")
    if run_as_non_root is False:
        findings.append(
            _finding(
                rule_id="K8S-003",
                title="Non-root execution explicitly disabled (runAsNonRoot: false)",
                severity="High",
                confidence_score=0.95,
                location=loc,
                evidence=f"{non_root_scope}.securityContext.runAsNonRoot = false",
                description=(
                    f"Container '{container.name}' explicitly sets `runAsNonRoot: false`, "
                    "allowing root container execution."
                ),
                remediation="Set `securityContext.runAsNonRoot: true`.",
                file_path=resource.file_path,
            )
        )
    elif run_as_non_root is not True:
        findings.append(
            _finding(
                rule_id="K8S-003",
                title="Missing runAsNonRoot: true enforcement",
                severity="Medium",
                confidence_score=0.70,
                location=loc,
                evidence="securityContext.runAsNonRoot is not set",
                description=(
                    f"Container '{container.name}' does not enforce `runAsNonRoot: true`; "
                    "if the image defaults to root, the container will run as UID 0."
                ),
                remediation="Explicitly set `securityContext.runAsNonRoot: true` on the pod or container.",
                file_path=resource.file_path,
            )
        )

    # 3. allowPrivilegeEscalation
    allow_pe = c_sc.get("allowPrivilegeEscalation")
    if allow_pe is True:
        findings.append(
            _finding(
                rule_id="K8S-004",
                title="Privilege escalation enabled (allowPrivilegeEscalation: true)",
                severity="High",
                confidence_score=0.95,
                location=loc,
                evidence="securityContext.allowPrivilegeEscalation = true",
                description=(
                    f"Container '{container.name}' allows child processes to gain more privileges "
                    "than the parent process (e.g. via setuid binaries)."
                ),
                remediation="Set `securityContext.allowPrivilegeEscalation: false`.",
                file_path=resource.file_path,
            )
        )
    elif allow_pe is not False:
        findings.append(
            _finding(
                rule_id="K8S-004",
                title="allowPrivilegeEscalation not explicitly disabled",
                severity="Medium",
                confidence_score=0.65,
                location=loc,
                evidence="securityContext.allowPrivilegeEscalation is not set (defaults to true)",
                description=(
                    f"Container '{container.name}' omits `allowPrivilegeEscalation: false`, "
                    "leaving privilege escalation permitted by default."
                ),
                remediation="Explicitly set `securityContext.allowPrivilegeEscalation: false`.",
                file_path=resource.file_path,
            )
        )

    # 4. readOnlyRootFilesystem
    ro_fs = c_sc.get("readOnlyRootFilesystem")
    if ro_fs is not True:
        is_explicit_false = ro_fs is False
        findings.append(
            _finding(
                rule_id="K8S-007",
                title=(
                    "Writable root filesystem explicitly enabled"
                    if is_explicit_false
                    else "readOnlyRootFilesystem not enabled"
                ),
                severity="Medium",
                confidence_score=0.90 if is_explicit_false else 0.70,
                location=loc,
                evidence=(
                    "securityContext.readOnlyRootFilesystem = false"
                    if is_explicit_false
                    else "securityContext.readOnlyRootFilesystem is not set"
                ),
                description=(
                    f"Container '{container.name}' has a writable root filesystem, allowing "
                    "attackers to modify binaries or drop malicious payloads at runtime."
                ),
                remediation="Set `securityContext.readOnlyRootFilesystem: true` and mount emptyDir volumes for writable paths.",
                file_path=resource.file_path,
            )
        )

    return findings


def _check_container_capabilities(
    resource: KubernetesResource, container: ContainerSpec
) -> List[Finding]:
    findings: List[Finding] = []
    loc = _resource_location(resource, container)
    caps = container.security_context.get("capabilities")
    caps_dict = caps if isinstance(caps, dict) else {}

    added = [str(c).upper() for c in (caps_dict.get("add") or [])]
    dropped = [str(c).upper() for c in (caps_dict.get("drop") or [])]

    if added:
        critical_caps = [c for c in added if c in _CRITICAL_CAPABILITIES]
        dangerous_caps = [c for c in added if c in _DANGEROUS_CAPABILITIES]
        if critical_caps or dangerous_caps:
            flagged = critical_caps + dangerous_caps
            severity = "Critical" if critical_caps else "High"
            findings.append(
                _finding(
                    rule_id="K8S-005",
                    title="Dangerous Linux capabilities added to container",
                    severity=severity,
                    confidence_score=0.95,
                    location=loc,
                    evidence=f"capabilities.add = {flagged}",
                    description=(
                        f"Container '{container.name}' adds privileged Linux capability/capabilities "
                        f"({', '.join(flagged)}), significantly increasing container escape risk."
                    ),
                    remediation="Drop `ALL` capabilities and avoid adding `SYS_ADMIN`, `NET_ADMIN`, `SYS_PTRACE`, or `ALL`.",
                    file_path=resource.file_path,
                )
            )
        else:
            findings.append(
                _finding(
                    rule_id="K8S-005",
                    title="Additional Linux capabilities granted to container",
                    severity="Medium",
                    confidence_score=0.75,
                    location=loc,
                    evidence=f"capabilities.add = {added}",
                    description=(
                        f"Container '{container.name}' explicitly adds Linux capabilities ({', '.join(added)})."
                    ),
                    remediation="Ensure only strictly required capabilities are added after dropping `ALL`.",
                    file_path=resource.file_path,
                )
            )

    if "ALL" not in dropped:
        findings.append(
            _finding(
                rule_id="K8S-006",
                title="Missing capability restriction (capabilities.drop does not include ALL)",
                severity="Medium",
                confidence_score=0.75,
                location=loc,
                evidence=(
                    f"capabilities.drop = {dropped}"
                    if dropped
                    else "securityContext.capabilities.drop is not set"
                ),
                description=(
                    f"Container '{container.name}' retains default Linux capabilities instead of "
                    "dropping `ALL`."
                ),
                remediation="Add `capabilities: { drop: ['ALL'] }` to the container `securityContext`.",
                file_path=resource.file_path,
            )
        )

    return findings


def _is_sensitive_host_path(path: str) -> bool:
    cleaned = path.rstrip("/") or "/"
    if cleaned in _CRITICAL_HOST_PATHS:
        return True
    return any(
        cleaned == prefix or cleaned.startswith(prefix + "/")
        for prefix in _SENSITIVE_HOST_PATH_PREFIXES
    )


def _check_host_mounts(resource: KubernetesResource, pod_spec: PodSpec) -> List[Finding]:
    """Flag hostPath volumes, sensitive host paths, and writable mounts."""
    findings: List[Finding] = []
    host_volumes: Dict[str, str] = {}

    for vol in pod_spec.volumes:
        vol_name = str(vol.get("name") or "(unnamed)")
        host_path = vol.get("hostPath")
        if not isinstance(host_path, dict):
            continue
        raw_path = str(host_path.get("path") or "").strip()
        host_volumes[vol_name] = raw_path
        loc = _resource_location(resource)

        cleaned = raw_path.rstrip("/") or "/"
        if cleaned in _CRITICAL_HOST_PATHS or _is_sensitive_host_path(raw_path):
            severity = "Critical" if cleaned in _CRITICAL_HOST_PATHS else "High"
            findings.append(
                _finding(
                    rule_id="K8S-009",
                    title=f"Sensitive host path mounted ({raw_path or 'hostPath'})",
                    severity=severity,
                    confidence_score=0.95,
                    location=loc,
                    evidence=f"volumes[{vol_name}].hostPath.path = {raw_path}",
                    description=(
                        f"Volume '{vol_name}' mounts sensitive host path '{raw_path}' into the pod, "
                        "exposing host secrets, sockets, or system state."
                    ),
                    remediation="Avoid `hostPath` mounts for sensitive paths; use Kubernetes Volumes, Secrets, or PVCs.",
                    file_path=resource.file_path,
                )
            )
        else:
            findings.append(
                _finding(
                    rule_id="K8S-008",
                    title="Host filesystem (hostPath) volume mounted",
                    severity="Medium",
                    confidence_score=0.90,
                    location=loc,
                    evidence=f"volumes[{vol_name}].hostPath.path = {raw_path}",
                    description=(
                        f"Volume '{vol_name}' uses `hostPath` ('{raw_path}'), coupling the pod to the "
                        "underlying node filesystem and weakening isolation."
                    ),
                    remediation="Replace `hostPath` with `emptyDir`, `ConfigMap`, or a `PersistentVolumeClaim`.",
                    file_path=resource.file_path,
                )
            )

    if host_volumes:
        for container in pod_spec.all_containers:
            c_loc = _resource_location(resource, container)
            for mount in container.volume_mounts:
                vol_name = str(mount.get("name") or "")
                if vol_name not in host_volumes:
                    continue
                if mount.get("readOnly") is not True:
                    host_p = host_volumes[vol_name]
                    mount_p = str(mount.get("mountPath") or "")
                    findings.append(
                        _finding(
                            rule_id="K8S-010",
                            title="Writable hostPath mount inside container",
                            severity="High",
                            confidence_score=0.90,
                            location=c_loc,
                            evidence=f"volumeMounts[{vol_name}] -> {mount_p} (hostPath={host_p}, readOnly!=true)",
                            description=(
                                f"Container '{container.name}' mounts hostPath volume '{vol_name}' ('{host_p}') "
                                f"at '{mount_p}' without `readOnly: true`, allowing writes to the host."
                            ),
                            remediation="Remove the `hostPath` mount or set `readOnly: true` on the `volumeMount`.",
                            file_path=resource.file_path,
                        )
                    )

    return findings


def _check_pod_namespaces(resource: KubernetesResource, pod_spec: PodSpec) -> List[Finding]:
    findings: List[Finding] = []
    loc = _resource_location(resource)

    pod_flags = [
        (
            pod_spec.host_pid,
            "K8S-011",
            "Pod shares host PID namespace (hostPID: true)",
            "Critical",
            "spec.hostPID = true",
            "Sharing the host PID namespace lets containers inspect and signal host processes.",
            "Set `hostPID: false` (or omit it).",
        ),
        (
            pod_spec.host_network,
            "K8S-012",
            "Pod shares host network namespace (hostNetwork: true)",
            "High",
            "spec.hostNetwork = true",
            "Sharing the host network exposes host interfaces and bypasses Kubernetes NetworkPolicies.",
            "Set `hostNetwork: false` unless strictly required for CNI/node networking.",
        ),
        (
            pod_spec.host_ipc,
            "K8S-013",
            "Pod shares host IPC namespace (hostIPC: true)",
            "High",
            "spec.hostIPC = true",
            "Sharing the host IPC namespace allows containers to access host shared memory segments.",
            "Set `hostIPC: false` (or omit it).",
        ),
        (
            pod_spec.share_process_namespace,
            "K8S-014",
            "Containers share process namespace (shareProcessNamespace: true)",
            "Medium",
            "spec.shareProcessNamespace = true",
            "Sharing the process namespace lets sidecars/containers inspect each other's processes and environment.",
            "Disable `shareProcessNamespace` unless explicit cross-container signaling is required.",
        ),
    ]

    for enabled, rule_id, title, severity, evidence, desc, rem in pod_flags:
        if enabled:
            findings.append(
                _finding(
                    rule_id=rule_id,
                    title=title,
                    severity=severity,
                    confidence_score=1.0,
                    location=loc,
                    evidence=evidence,
                    description=desc,
                    remediation=rem,
                    file_path=resource.file_path,
                )
            )

    return findings


def check_pod_security(resource: KubernetesResource) -> List[Finding]:
    """Analyze container privilege, capabilities, filesystem mounts, and pod isolation."""
    if resource.pod_spec is None:
        return []

    pod_spec = resource.pod_spec
    findings: List[Finding] = []
    findings.extend(_check_pod_namespaces(resource, pod_spec))
    findings.extend(_check_host_mounts(resource, pod_spec))

    for container in pod_spec.all_containers:
        findings.extend(_check_container_privilege_and_identity(resource, pod_spec, container))
        findings.extend(_check_container_capabilities(resource, container))

    return findings
