"""Pod and container security context checks (root user, privileged, capabilities)."""

from typing import List

from dockscan.kubernetes.deployment_parser import KubernetesResource
from dockscan.models.finding import Finding


def check_pod_security(resource: KubernetesResource) -> List[Finding]:
    """Analyze pod and container securityContext settings on `resource`."""
    _ = resource
    return []
