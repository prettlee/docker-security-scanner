"""Kubernetes YAML manifest loader using PyYAML's safe_load_all."""

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Union

try:
    import yaml
except ImportError:  # pragma: no cover - verified in environments without PyYAML
    yaml = None  # type: ignore[assignment]


class ManifestLoadError(RuntimeError):
    """Raised when Kubernetes manifest files cannot be discovered or parsed."""


@dataclass(frozen=True)
class ManifestDocument:
    """Represents a single parsed YAML document from a Kubernetes manifest file."""

    file_path: str
    document_index: int
    data: Dict[str, Any] = field(default_factory=dict)


def _require_pyyaml() -> Any:
    if yaml is None:
        raise ManifestLoadError(
            "PyYAML is required to parse Kubernetes manifests. Install it with `pip install pyyaml`."
        )
    return yaml


def discover_manifest_files(target: Union[str, Path]) -> List[Path]:
    """Discover `.yaml` and `.yml` files from a file or directory path."""
    path = Path(target)
    if path.is_file():
        return [path]
    if path.is_dir():
        return sorted(
            p
            for p in path.rglob("*")
            if p.is_file() and p.suffix.lower() in (".yaml", ".yml")
        )
    raise ManifestLoadError(f"Kubernetes manifest path not found: {target}")


def load_yaml_file(path: Union[str, Path]) -> List[ManifestDocument]:
    """Load all YAML documents from a single manifest file using `yaml.safe_load_all`.

    Empty files and null YAML documents (e.g. blank `---` sections) are skipped.
    Raises `ManifestLoadError` on malformed YAML, unreadable files, or non-mapping
    top-level YAML documents.
    """
    yaml_mod = _require_pyyaml()
    file_path = Path(path)

    try:
        with file_path.open("r", encoding="utf-8") as handle:
            raw_docs = list(yaml_mod.safe_load_all(handle))
    except yaml_mod.YAMLError as exc:
        raise ManifestLoadError(
            f"Malformed YAML in '{file_path}': {exc}"
        ) from exc
    except OSError as exc:
        raise ManifestLoadError(
            f"Unable to read manifest '{file_path}': {exc}"
        ) from exc

    documents: List[ManifestDocument] = []
    for idx, doc in enumerate(raw_docs):
        if doc is None:
            continue
        if not isinstance(doc, dict):
            raise ManifestLoadError(
                f"Expected a YAML mapping in '{file_path}' (document {idx}), got {type(doc).__name__}."
            )
        documents.append(
            ManifestDocument(
                file_path=str(file_path),
                document_index=idx,
                data=doc,
            )
        )
    return documents


def load_manifests(
    target: Union[str, Path],
    *,
    strict: bool = False,
    warnings: Optional[List[str]] = None,
) -> List[ManifestDocument]:
    """Load and parse Kubernetes YAML manifests from a file or directory.

    When `strict` is False (default), malformed files are skipped and recorded in
    `warnings` so all valid documents in a directory still load cleanly. When
    `strict` is True, the first malformed file raises `ManifestLoadError`.
    """
    _require_pyyaml()
    files = discover_manifest_files(target)
    documents: List[ManifestDocument] = []

    for manifest_file in files:
        try:
            documents.extend(load_yaml_file(manifest_file))
        except ManifestLoadError as exc:
            if strict:
                raise
            if warnings is not None:
                warnings.append(str(exc))

    return documents
