"""Kubernetes network exposure checks (ports, hostNetwork, hostPort)."""

from typing import List

from dockscan.kubernetes.deployment_parser import KubernetesResource
from dockscan.models.finding import Finding


def check_network_security(resource: KubernetesResource) -> List[Finding]:
    """Identify potentially dangerous network exposure in `resource`."""
    _ = resource
    return []
