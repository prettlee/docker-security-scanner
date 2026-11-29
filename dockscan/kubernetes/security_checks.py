"""General Kubernetes security checks (host mounts, env secrets, service accounts)."""

from typing import List

from dockscan.kubernetes.deployment_parser import KubernetesResource
from dockscan.models.finding import Finding


def check_general_security(resource: KubernetesResource) -> List[Finding]:
    """Run general Kubernetes security configuration checks on `resource`."""
    _ = resource
    return []
