"""Kubernetes secrets scanning across env vars, ConfigMaps, args, annotations, labels, and Secrets."""

import re
from typing import Dict, List

from dockscan.kubernetes.deployment_parser import KubernetesResource
from dockscan.models.finding import Finding, redact_secret
from dockscan.reporting import score_confidence
from dockscan.secrets.entropy_detector import detect_high_entropy_in_text
from dockscan.secrets.pattern_detector import detect_patterns_in_text
from dockscan.secrets.rules import SUSPICIOUS_KEY_INDICATORS, is_placeholder

_CLI_SECRET_RE = re.compile(
    r"(?i)(?:--?(?:password|passwd|pwd|token|secret|api-key|apikey)(?:=|\s+)|-u\s+[^\s:]+:)([^\s\"']+)"
)


def _resource_location(resource: KubernetesResource, detail: str = "") -> str:
    prefix = f"{resource.file_path}:" if resource.file_path else ""
    base = f"{prefix}{resource.namespace}/{resource.kind}/{resource.name}"
    return f"{base} {detail}".strip()


def _make_secret_finding(
    *,
    rule_id: str,
    title: str,
    severity: str,
    confidence_score: float,
    location: str,
    redacted_secret: str,
    description: str,
    remediation: str,
    file_path: str,
    detector: str = "kubernetes",
) -> Finding:
    label, score = score_confidence(detector="metadata", explicit_score=confidence_score)
    return Finding(
        rule_id=rule_id,
        title=title,
        severity=severity,
        confidence=label,
        confidence_score=score,
        source="kubernetes",
        location=location,
        redacted_secret=redacted_secret,
        description=description,
        remediation=remediation,
        detector=detector,
        category="secret",
        file_path=file_path or None,
    )


def _scan_kv_entries(
    entries: Dict[str, str],
    *,
    resource: KubernetesResource,
    context_label: str,
    rule_id: str = "K8S-029",
) -> List[Finding]:
    """Scan key/value pairs using regex, entropy, and suspicious key indicators."""
    findings: List[Finding] = []
    for key in sorted(entries):
        value = entries[key]
        if not value or is_placeholder(value):
            continue

        loc = _resource_location(resource, f"({context_label}: {key})")
        combined = f"{key}={value}"

        pattern_matches = detect_patterns_in_text(
            combined,
            source="kubernetes",
            location_prefix=loc,
            file_path=resource.file_path,
            include_line_numbers=False,
        )
        if pattern_matches:
            for pm in pattern_matches:
                pm.finding.category = "secret"
                findings.append(pm.finding)
            continue

        entropy_matches = detect_high_entropy_in_text(
            combined,
            source="kubernetes",
            location_prefix=loc,
            file_path=resource.file_path,
            include_line_numbers=False,
        )
        if entropy_matches:
            for ef in entropy_matches:
                ef.category = "secret"
                findings.append(ef)
            continue

        upper_key = key.upper()
        matched = [ind for ind in SUSPICIOUS_KEY_INDICATORS if ind in upper_key]
        if matched:
            findings.append(
                _make_secret_finding(
                    rule_id=rule_id,
                    title=f"Hardcoded secret-like credential in {context_label} '{key}'",
                    severity="High",
                    confidence_score=0.80,
                    location=loc,
                    redacted_secret=f"{key}={redact_secret(value)}",
                    description=(
                        f"{context_label} key '{key}' contains a literal value matching secret "
                        f"indicator(s): {', '.join(matched)}."
                    ),
                    remediation=(
                        "Remove plaintext credentials from manifests and use a dedicated secret manager "
                        "(e.g. External Secrets Operator, SealedSecrets, or KMS-encrypted stores)."
                    ),
                    file_path=resource.file_path,
                )
            )
    return findings


def _check_workload_secrets(resource: KubernetesResource) -> List[Finding]:
    if resource.pod_spec is None:
        return []

    findings: List[Finding] = []
    pod_spec = resource.pod_spec

    # Pod template annotations & labels (separate from top-level metadata to avoid duplicates)
    if pod_spec.annotations:
        findings.extend(
            _scan_kv_entries(
                pod_spec.annotations,
                resource=resource,
                context_label="pod.annotations",
            )
        )
    if pod_spec.labels:
        findings.extend(
            _scan_kv_entries(
                pod_spec.labels,
                resource=resource,
                context_label="pod.labels",
            )
        )

    for container in pod_spec.all_containers:
        role = "initContainer" if container.is_init_container else "container"

        # 1. Environment variables with literal values (ignore valueFrom.secretKeyRef)
        literal_envs = {
            ev.name: ev.value
            for ev in container.env_vars
            if ev.has_literal_value and ev.value is not None
        }
        if literal_envs:
            findings.extend(
                _scan_kv_entries(
                    literal_envs,
                    resource=resource,
                    context_label=f"{role} '{container.name}' env",
                )
            )

        # 2. Command & args
        cmd_text = "\n".join([*container.command, *container.args])
        if cmd_text.strip():
            cmd_loc = _resource_location(resource, f"({role} '{container.name}' command/args)")
            p_matches = detect_patterns_in_text(
                cmd_text,
                source="kubernetes",
                location_prefix=cmd_loc,
                file_path=resource.file_path,
                include_line_numbers=False,
            )
            for pm in p_matches:
                pm.finding.category = "secret"
                findings.append(pm.finding)
            covered = {(pm.line_number, pm.start_col, pm.end_col) for pm in p_matches}
            e_matches = detect_high_entropy_in_text(
                cmd_text,
                source="kubernetes",
                location_prefix=cmd_loc,
                file_path=resource.file_path,
                include_line_numbers=False,
                covered_spans=covered,
            )
            for ef in e_matches:
                ef.category = "secret"
                findings.append(ef)
            if not p_matches and not e_matches:
                for cli_match in _CLI_SECRET_RE.finditer(cmd_text):
                    raw_val = cli_match.group(1)
                    if is_placeholder(raw_val) or raw_val.startswith("$"):
                        continue
                    findings.append(
                        _make_secret_finding(
                            rule_id="K8S-029",
                            title="Hardcoded credential passed in container command/args",
                            severity="High",
                            confidence_score=0.90,
                            location=cmd_loc,
                            redacted_secret=redact_secret(raw_val),
                            description=(
                                f"Container '{container.name}' passes a literal credential via CLI flags in `command`/`args`."
                            ),
                            remediation="Pass credentials via mounted Secrets or external secret managers instead of CLI arguments.",
                            file_path=resource.file_path,
                        )
                    )

    return findings


def _check_configmap_secrets(resource: KubernetesResource) -> List[Finding]:
    if resource.kind != "ConfigMap":
        return []
    findings: List[Finding] = []
    for field_name in ("data", "binaryData"):
        raw_map = resource.raw.get(field_name)
        if isinstance(raw_map, dict):
            str_map = {str(k): str(v) for k, v in raw_map.items() if v is not None}
            findings.extend(
                _scan_kv_entries(
                    str_map,
                    resource=resource,
                    context_label=f"ConfigMap.{field_name}",
                )
            )
    return findings


def _check_secret_manifest(resource: KubernetesResource) -> List[Finding]:
    """Flag raw Kubernetes Secret manifests (base64 encoding is not encryption)."""
    if resource.kind != "Secret":
        return []

    data_keys: List[str] = []
    for field_name in ("data", "stringData"):
        raw_map = resource.raw.get(field_name)
        if isinstance(raw_map, dict):
            data_keys.extend(str(k) for k in raw_map.keys())

    if not data_keys:
        return []

    key_list = ", ".join(sorted(set(data_keys))[:6])
    return [
        _make_secret_finding(
            rule_id="K8S-030",
            title="Kubernetes Secret manifest contains unencrypted base64/plaintext secret data",
            severity="Medium",
            confidence_score=0.90,
            location=_resource_location(resource),
            redacted_secret=f"Secret keys: [{key_list}] (values redacted)",
            description=(
                f"Secret '{resource.name}' embeds credential keys ({key_list}) directly in a "
                "Kubernetes YAML manifest. Base64 encoding in `Secret.data` is not encryption."
            ),
            remediation=(
                "Avoid committing raw Kubernetes `Secret` manifests; use SealedSecrets, "
                "External Secrets Operator, or KMS-encrypted secret management."
            ),
            file_path=resource.file_path,
        )
    ]


def check_k8s_secrets(resource: KubernetesResource) -> List[Finding]:
    """Detect exposed secrets across workloads, ConfigMaps, metadata, and Secret manifests."""
    findings: List[Finding] = []

    if resource.annotations:
        findings.extend(
            _scan_kv_entries(
                resource.annotations,
                resource=resource,
                context_label="metadata.annotations",
            )
        )
    if resource.labels:
        findings.extend(
            _scan_kv_entries(
                resource.labels,
                resource=resource,
                context_label="metadata.labels",
            )
        )

    findings.extend(_check_workload_secrets(resource))
    findings.extend(_check_configmap_secrets(resource))
    findings.extend(_check_secret_manifest(resource))
    return findings
