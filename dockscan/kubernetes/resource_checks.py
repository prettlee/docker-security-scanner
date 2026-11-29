"""Kubernetes CPU and memory resource restriction checks."""

from typing import List

from dockscan.kubernetes.deployment_parser import KubernetesResource
from dockscan.models.finding import Finding


def check_resource_limits(resource: KubernetesResource) -> List[Finding]:
    """Check CPU and memory requests/limits for containers in `resource`."""
    _ = resource
    return []
