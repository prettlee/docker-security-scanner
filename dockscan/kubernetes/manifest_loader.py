"""Kubernetes YAML manifest loader interfaces and file discovery."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Union


class ManifestLoadError(RuntimeError):
    """Raised when Kubernetes manifest files cannot be discovered or parsed."""


@dataclass(frozen=True)
class ManifestDocument:
    """Represents a single parsed YAML document from a Kubernetes manifest file."""

    file_path: str
    document_index: int
    data: Dict[str, Any] = field(default_factory=dict)


def discover_manifest_files(target: Union[str, Path]) -> List[Path]:
    """Discover `.yaml` and `.yml` files from a file or directory path."""
    path = Path(target)
    if path.is_file():
        return [path]
    if path.is_dir():
        files = sorted(
            p
            for p in path.rglob("*")
            if p.is_file() and p.suffix.lower() in (".yaml", ".yml")
        )
        return files
    raise ManifestLoadError(f"Kubernetes manifest path not found: {target}")


def load_manifests(target: Union[str, Path]) -> List[ManifestDocument]:
    """Load and parse Kubernetes YAML manifests from `target` (implemented in Step 2)."""
    discover_manifest_files(target)
    return []
