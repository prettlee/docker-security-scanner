"""Kubernetes RBAC analysis for Roles, ClusterRoles, RoleBindings, and ClusterRoleBindings."""

from typing import Any, Dict, Iterable, List, Set

from dockscan.kubernetes.deployment_parser import KubernetesResource
from dockscan.models.finding import Finding
from dockscan.reporting import score_confidence

_BUILT_IN_PRIVILEGED_ROLES = frozenset({"cluster-admin", "admin", "edit"})
_DANGEROUS_VERBS = frozenset({"*", "escalate", "bind", "impersonate"})
_SECRET_READ_WRITE_VERBS = frozenset({"*", "get", "list", "watch", "create", "update", "patch"})
_BROAD_SYSTEM_GROUPS = frozenset({"system:unauthenticated", "system:anonymous", "system:authenticated"})


def _rbac_location(resource: KubernetesResource, detail: str = "") -> str:
    prefix = f"{resource.file_path}:" if resource.file_path else ""
    ns_part = (
        f"{resource.namespace}/"
        if resource.kind in ("Role", "RoleBinding")
        else ""
    )
    base = f"{prefix}{ns_part}{resource.kind}/{resource.name}"
    return f"{base} {detail}".strip()


def _rbac_finding(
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


def _str_list(raw: Any) -> List[str]:
    if not isinstance(raw, list):
        return []
    return [str(x) for x in raw]


def _role_has_overly_permissive_rules(resource: KubernetesResource) -> bool:
    if resource.kind not in ("Role", "ClusterRole"):
        return False
    rules = resource.raw.get("rules")
    if not isinstance(rules, list):
        return False
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        api_groups = _str_list(rule.get("apiGroups"))
        resources = _str_list(rule.get("resources"))
        verbs = _str_list(rule.get("verbs"))
        if "*" in resources or "*" in verbs or "*" in api_groups:
            return True
        if "secrets" in resources and any(v in _SECRET_READ_WRITE_VERBS for v in verbs):
            return True
        if any(v in _DANGEROUS_VERBS for v in verbs):
            return True
    return False


def _check_role_rules(resource: KubernetesResource) -> List[Finding]:
    if resource.kind not in ("Role", "ClusterRole"):
        return []

    rules = resource.raw.get("rules")
    if not isinstance(rules, list):
        return []

    findings: List[Finding] = []
    is_cluster_role = resource.kind == "ClusterRole"

    for idx, rule in enumerate(rules):
        if not isinstance(rule, dict):
            continue

        api_groups = _str_list(rule.get("apiGroups"))
        resources = _str_list(rule.get("resources"))
        verbs = _str_list(rule.get("verbs"))
        loc = _rbac_location(resource, f"(rule[{idx}])")

        # 1. Wildcard permissions
        if "*" in api_groups and "*" in resources and "*" in verbs:
            findings.append(
                _rbac_finding(
                    rule_id="K8S-031",
                    title=f"{resource.kind} grants full wildcard ('*') permissions",
                    severity="Critical",
                    confidence_score=1.0,
                    location=loc,
                    evidence="apiGroups=['*'], resources=['*'], verbs=['*']",
                    description=(
                        f"{resource.kind} '{resource.name}' allows any verb on any resource in any API group, "
                        "granting full administrative control."
                    ),
                    remediation="Replace wildcard `*` entries with explicit API groups, resources, and minimal verbs.",
                    file_path=resource.file_path,
                )
            )
            continue

        if "*" in resources or "*" in verbs:
            findings.append(
                _rbac_finding(
                    rule_id="K8S-031",
                    title=f"{resource.kind} uses wildcard ('*') permissions",
                    severity="High",
                    confidence_score=0.95,
                    location=loc,
                    evidence=f"apiGroups={api_groups}, resources={resources}, verbs={verbs}",
                    description=(
                        f"{resource.kind} '{resource.name}' uses wildcard `*` in `resources` or `verbs`, "
                        "broadening access beyond least privilege."
                    ),
                    remediation="Scope `resources` and `verbs` to only the specific operations required.",
                    file_path=resource.file_path,
                )
            )

        # 2. Access to secrets
        if "secrets" in resources and any(v in _SECRET_READ_WRITE_VERBS for v in verbs):
            findings.append(
                _rbac_finding(
                    rule_id="K8S-032",
                    title=f"{resource.kind} grants access to Kubernetes secrets",
                    severity="Critical" if is_cluster_role else "High",
                    confidence_score=0.95,
                    location=loc,
                    evidence=f"resources={resources}, verbs={verbs}",
                    description=(
                        f"{resource.kind} '{resource.name}' allows reading or modifying `secrets` "
                        f"({'cluster-wide' if is_cluster_role else f'in namespace {resource.namespace}'}), "
                        "enabling credential theft."
                    ),
                    remediation="Restrict `secrets` access via `resourceNames` or remove secret permissions if unneeded.",
                    file_path=resource.file_path,
                )
            )

        # 3. Privilege escalation verbs or pods/exec
        escalation_verbs = [v for v in verbs if v in ("escalate", "bind", "impersonate")]
        if escalation_verbs or "pods/exec" in resources or "pods/attach" in resources:
            findings.append(
                _rbac_finding(
                    rule_id="K8S-033",
                    title=f"{resource.kind} grants privilege escalation or pod exec permissions",
                    severity="High",
                    confidence_score=0.90,
                    location=loc,
                    evidence=f"resources={resources}, verbs={verbs}",
                    description=(
                        f"{resource.kind} '{resource.name}' grants dangerous escalation or interactive "
                        "execution permissions (`escalate`/`bind`/`impersonate`/`pods/exec`)."
                    ),
                    remediation="Remove `escalate`, `bind`, `impersonate`, and `pods/exec` unless strictly required for break-glass admin roles.",
                    file_path=resource.file_path,
                )
            )

    return findings


def _check_single_binding(
    resource: KubernetesResource,
    overly_permissive_roles: Set[tuple[str, str, str]],
) -> List[Finding]:
    if resource.kind not in ("RoleBinding", "ClusterRoleBinding"):
        return []

    role_ref = resource.raw.get("roleRef")
    if not isinstance(role_ref, dict):
        return []

    role_kind = str(role_ref.get("kind") or "")
    role_name = str(role_ref.get("name") or "")
    subjects = resource.raw.get("subjects")
    subject_list = [s for s in subjects if isinstance(s, dict)] if isinstance(subjects, list) else []

    findings: List[Finding] = []
    loc = _rbac_location(resource)

    # 1. cluster-admin or built-in privileged ClusterRole binding
    if role_name == "cluster-admin":
        findings.append(
            _rbac_finding(
                rule_id="K8S-034",
                title=f"{resource.kind} grants 'cluster-admin' privileges",
                severity="Critical",
                confidence_score=1.0,
                location=loc,
                evidence=f"roleRef = {role_kind}/{role_name}",
                description=(
                    f"{resource.kind} '{resource.name}' binds subjects directly to `cluster-admin`, "
                    "granting unrestricted cluster-wide superuser access."
                ),
                remediation="Replace `cluster-admin` with a custom least-privilege Role/ClusterRole.",
                file_path=resource.file_path,
            )
        )

    # 2. Overly permissive role bound to ServiceAccount or broad system groups
    ref_ns = "" if role_kind == "ClusterRole" else resource.namespace
    is_permissive_role = (
        role_name in _BUILT_IN_PRIVILEGED_ROLES
        or (role_kind, ref_ns, role_name) in overly_permissive_roles
    )

    sa_subjects = [
        f"{s.get('namespace', resource.namespace)}/{s.get('name', '(unnamed)')}"
        for s in subject_list
        if s.get("kind") == "ServiceAccount"
    ]
    if is_permissive_role and sa_subjects:
        findings.append(
            _rbac_finding(
                rule_id="K8S-035",
                title=f"ServiceAccount bound to overly permissive {role_kind} '{role_name}'",
                severity="Critical" if role_name == "cluster-admin" else "High",
                confidence_score=0.95,
                location=loc,
                evidence=f"roleRef={role_kind}/{role_name}, serviceAccounts={sa_subjects}",
                description=(
                    f"{resource.kind} '{resource.name}' grants overly permissive role '{role_name}' "
                    f"to ServiceAccount(s) {', '.join(sa_subjects)}, expanding blast radius if a pod is compromised."
                ),
                remediation="Bind the ServiceAccount to a minimal, namespace-scoped Role instead.",
                file_path=resource.file_path,
            )
        )

    for subj in subject_list:
        subj_name = str(subj.get("name") or "")
        if subj_name in _BROAD_SYSTEM_GROUPS:
            severity = (
                "Critical"
                if subj_name in ("system:unauthenticated", "system:anonymous")
                else "High"
            )
            findings.append(
                _rbac_finding(
                    rule_id="K8S-036",
                    title=f"{resource.kind} grants permissions to broad group '{subj_name}'",
                    severity=severity,
                    confidence_score=0.95,
                    location=loc,
                    evidence=f"subject={subj.get('kind')}:{subj_name}, roleRef={role_kind}/{role_name}",
                    description=(
                        f"{resource.kind} '{resource.name}' binds '{subj_name}' to '{role_name}', "
                        "exposing cluster permissions to unauthenticated or all authenticated callers."
                    ),
                    remediation="Remove broad system groups from RBAC bindings and grant access to specific identities only.",
                    file_path=resource.file_path,
                )
            )

    return findings


def check_rbac(resource: KubernetesResource) -> List[Finding]:
    """Run single-resource RBAC checks on Roles, ClusterRoles, and Bindings."""
    findings: List[Finding] = []
    findings.extend(_check_role_rules(resource))
    findings.extend(_check_single_binding(resource, overly_permissive_roles=set()))
    return findings


def check_rbac_bindings(resources: Iterable[KubernetesResource]) -> List[Finding]:
    """Cross-resource RBAC binding check resolving Role/ClusterRole definitions."""
    resource_list = list(resources)
    overly_permissive_roles: Set[tuple[str, str, str]] = set()
    for res in resource_list:
        if _role_has_overly_permissive_rules(res):
            ns = "" if res.kind == "ClusterRole" else res.namespace
            overly_permissive_roles.add((res.kind, ns, res.name))

    findings: List[Finding] = []
    for res in resource_list:
        findings.extend(_check_single_binding(res, overly_permissive_roles))
    return findings
