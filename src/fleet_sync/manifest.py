# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Declarative fleet manifest loader, validator, and atomic writer."""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

SCHEMA_VERSION = "1.0"
VALID_IMAGE_GROUPS: frozenset[str] = frozenset({"qa-11x", "third-party", "ops-11x"})
DEFAULT_SKIP_PATHS: tuple[str, ...] = (
    "CHANGELOG.md",
    "CHANGELOG.es.md",
    "mcp-server/CHANGELOG.md",
    "mcp-server/CHANGELOG.es.md",
    "manifest.json",
    "graphify-out/**",
)

_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_REPO_RE = re.compile(r"^[a-z0-9]+(?:[._/-][a-z0-9]+)*$")
_TAG_RE = re.compile(r"^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$")
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_PLATFORM_RE = re.compile(r"^[a-z0-9_-]+/[a-z0-9_-]+(?:/[a-z0-9_-]+)?$")
_SHORT_PREFIX_RE = re.compile(r"^@sha256:[0-9a-f]{6,16}\.\.\.$")


class ManifestError(ValueError):
    """Raised when a manifest file or JSON document fails validation."""


@dataclass(frozen=True)
class TrivyGate:
    """Vulnerability threshold gate for Trivy image scans."""

    max_high: int = 0
    max_critical: int = 0


@dataclass(frozen=True)
class ImageSpec:
    """Declarative specification of a pinned OCI image."""

    id: str
    repo: str
    tag: str
    digest: str
    required_platforms: tuple[str, ...]
    require_non_root: bool
    trivy_gate: TrivyGate
    short_prefix_patterns: tuple[str, ...] = ()
    runtime_probes: tuple[str, ...] = ()
    group: str = "qa-11x"
    source_dir: str | None = None

    @property
    def tag_ref(self) -> str:
        """Return canonical repository:tag reference."""
        return f"{self.repo}:{self.tag}"

    def digest_ref(self, digest: str | None = None) -> str:
        """Return immutable repository@digest reference."""
        target = digest if digest is not None else self.digest
        return f"{self.repo}@{target}"


@dataclass(frozen=True)
class FleetManifest:
    """Validated fleet catalog loaded from fleet-manifest.json."""

    schema_version: str
    images: tuple[ImageSpec, ...]
    skip_paths: tuple[str, ...]

    def by_id(self) -> dict[str, ImageSpec]:
        """Return a mapping from image ID to ImageSpec."""
        return {img.id: img for img in self.images}

    def filter_group(self, group: str | None) -> FleetManifest:
        """Return a sub-manifest filtered to a single validated group."""
        if group is None:
            return self
        if group not in VALID_IMAGE_GROUPS:
            raise ManifestError(f"Unknown image group: {group!r}")
        filtered = tuple(filter(lambda img: img.group == group, self.images))
        if not filtered:
            raise ManifestError(f"No images found for group: {group!r}")
        return FleetManifest(
            schema_version=self.schema_version,
            images=filtered,
            skip_paths=self.skip_paths,
        )


def reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """JSON object_pairs_hook that rejects duplicate keys."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ManifestError(f"Duplicate JSON key detected: {key!r}")
        result[key] = value
    return result


def load_strict_json(raw_text: str, source: str = "<input>") -> Any:
    """Parse JSON text while strictly rejecting duplicate object keys."""
    try:
        return json.loads(raw_text, object_pairs_hook=reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ManifestError(f"Invalid JSON in {source}: {exc.msg}") from exc


def validate_contained_path(base_dir: Path, candidate: Path) -> Path:
    """Enforce SEC-PATH-01: resolve paths and verify containment inside base_dir."""
    resolved_base = base_dir.resolve()
    resolved_target = candidate.resolve()
    if not resolved_target.is_relative_to(resolved_base):
        raise ManifestError(
            f"Path escape detected (SEC-PATH-01): {candidate} outside {resolved_base}"
        )
    return resolved_target


def validate_digest(value: Any, label: str = "digest") -> str:
    """Validate an immutable sha256 OCI digest string."""
    if not isinstance(value, str) or not _DIGEST_RE.match(value):
        raise ManifestError(f"Invalid {label}: expected sha256:<64 hex>, got {value!r}")
    return value


def _require_mapping(value: Any, label: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ManifestError(f"{label} must be a JSON object")
    return value


def _require_pattern(value: Any, pattern: re.Pattern[str], label: str) -> str:
    if not isinstance(value, str) or not pattern.match(value):
        raise ManifestError(f"Invalid {label}: {value!r}")
    return value


def _require_non_negative_int(value: Any, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ManifestError(f"{label} must be a non-negative integer, got {value!r}")
    return value


def _parse_trivy_gate(raw: Any, image_id: str) -> TrivyGate:
    if raw is None:
        return TrivyGate()
    gate = _require_mapping(raw, f"images[{image_id}].trivy_gate")
    max_high = _require_non_negative_int(gate.get("max_high", 0), f"{image_id}.max_high")
    max_crit = _require_non_negative_int(gate.get("max_critical", 0), f"{image_id}.max_critical")
    return TrivyGate(max_high=max_high, max_critical=max_crit)


def _parse_platforms(raw: Any, image_id: str) -> tuple[str, ...]:
    if not isinstance(raw, list) or not raw:
        raise ManifestError(f"images[{image_id}].required_platforms must be a non-empty list")
    platforms = tuple(_require_pattern(p, _PLATFORM_RE, f"{image_id}.platform") for p in raw)
    return platforms


def _parse_short_prefixes(raw: Any, image_id: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ManifestError(f"images[{image_id}].short_prefix_patterns must be a list")
    return tuple(_require_pattern(p, _SHORT_PREFIX_RE, f"{image_id}.short_prefix") for p in raw)


def _require_non_empty_probe(item: Any, image_id: str) -> str:
    if not isinstance(item, str) or not item.strip():
        raise ManifestError(f"images[{image_id}].runtime_probes entries must be non-empty str")
    return item


def _parse_probes(raw: Any, image_id: str) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, list):
        raise ManifestError(f"images[{image_id}].runtime_probes must be a list")
    return tuple(_require_non_empty_probe(item, image_id) for item in raw)


def _parse_group(raw: Any, repo: str, image_id: str) -> str:
    if raw is None:
        return "qa-11x" if repo.startswith("sinfallas/") else "third-party"
    if not isinstance(raw, str) or raw not in VALID_IMAGE_GROUPS:
        raise ManifestError(f"Invalid images[{image_id}].group: {raw!r}")
    return raw


def _parse_source_dir(raw: Any, image_id: str) -> str | None:
    if raw is None:
        return None
    return _require_pattern(raw, _ID_RE, f"images[{image_id}].source_dir")


def _parse_image_entry(raw: Any, index: int) -> ImageSpec:
    entry = _require_mapping(raw, f"images[{index}]")
    img_id = _require_pattern(entry.get("id"), _ID_RE, f"images[{index}].id")
    repo = _require_pattern(entry.get("repo"), _REPO_RE, f"images[{img_id}].repo")
    tag = _require_pattern(entry.get("tag"), _TAG_RE, f"images[{img_id}].tag")
    digest = validate_digest(entry.get("digest"), f"images[{img_id}].digest")
    req_non_root = entry.get("require_non_root", True)
    if not isinstance(req_non_root, bool):
        raise ManifestError(f"images[{img_id}].require_non_root must be a boolean")
    return ImageSpec(
        id=img_id,
        repo=repo,
        tag=tag,
        digest=digest,
        required_platforms=_parse_platforms(entry.get("required_platforms"), img_id),
        require_non_root=req_non_root,
        trivy_gate=_parse_trivy_gate(entry.get("trivy_gate"), img_id),
        short_prefix_patterns=_parse_short_prefixes(entry.get("short_prefix_patterns"), img_id),
        runtime_probes=_parse_probes(entry.get("runtime_probes"), img_id),
        group=_parse_group(entry.get("group"), repo, img_id),
        source_dir=_parse_source_dir(entry.get("source_dir"), img_id),
    )


def _is_unsafe_skip_chars(raw_path: str) -> bool:
    return "\x00" in raw_path or raw_path.startswith("/") or "\\" in raw_path


def _validate_skip_path(raw_path: Any) -> str:
    if not isinstance(raw_path, str) or not raw_path.strip():
        raise ManifestError(f"Invalid skip_paths entry: {raw_path!r}")
    if _is_unsafe_skip_chars(raw_path):
        raise ManifestError(f"Unsafe skip_paths entry (SEC-PATH-01): {raw_path!r}")
    if ".." in PurePosixPath(raw_path).parts:
        raise ManifestError(f"Path traversal in skip_paths (SEC-PATH-01): {raw_path!r}")
    return raw_path


def _parse_skip_paths(raw: Any) -> tuple[str, ...]:
    if raw is None:
        return DEFAULT_SKIP_PATHS
    if not isinstance(raw, list):
        raise ManifestError("skip_paths must be a list of relative paths or globs")
    return tuple(_validate_skip_path(item) for item in raw)


def _parse_images_list(raw_images: Any) -> tuple[ImageSpec, ...]:
    if not isinstance(raw_images, list) or not raw_images:
        raise ManifestError("manifest 'images' must be a non-empty list")
    specs: list[ImageSpec] = []
    seen_ids: set[str] = set()
    for idx, item in enumerate(raw_images):
        spec = _parse_image_entry(item, idx)
        if spec.id in seen_ids:
            raise ManifestError(f"Duplicate image id in manifest: {spec.id!r}")
        seen_ids.add(spec.id)
        specs.append(spec)
    return tuple(specs)


def parse_manifest_data(data: Any) -> FleetManifest:
    """Validate an already-parsed manifest JSON object."""
    root = _require_mapping(data, "manifest")
    version = root.get("schema_version")
    if version != SCHEMA_VERSION:
        raise ManifestError(
            f"Unsupported schema_version: expected {SCHEMA_VERSION!r}, got {version!r}"
        )
    images = _parse_images_list(root.get("images"))
    skip_paths = _parse_skip_paths(root.get("skip_paths"))
    return FleetManifest(schema_version=version, images=images, skip_paths=skip_paths)


def load_manifest(path: Path) -> FleetManifest:
    """Load and strictly validate fleet-manifest.json from disk."""
    if not path.is_file():
        raise ManifestError(f"Manifest file not found: {path}")
    raw_text = path.read_text(encoding="utf-8")
    data = load_strict_json(raw_text, source=str(path))
    return parse_manifest_data(data)


def compute_manifest_sha256(path: Path) -> str:
    """Return sha256:<hex> digest of a manifest file on disk."""
    if not path.is_file():
        raise ManifestError(f"Manifest file not found: {path}")
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    return f"sha256:{digest}"


def _serialize_image_spec(spec: ImageSpec) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": spec.id,
        "group": spec.group,
        "repo": spec.repo,
        "tag": spec.tag,
        "digest": spec.digest,
        "required_platforms": list(spec.required_platforms),
        "require_non_root": spec.require_non_root,
        "trivy_gate": {
            "max_high": spec.trivy_gate.max_high,
            "max_critical": spec.trivy_gate.max_critical,
        },
    }
    if spec.source_dir is not None:
        payload["source_dir"] = spec.source_dir
    if spec.short_prefix_patterns:
        payload["short_prefix_patterns"] = list(spec.short_prefix_patterns)
    payload["runtime_probes"] = list(spec.runtime_probes)
    return payload


def manifest_to_dict(manifest: FleetManifest) -> dict[str, Any]:
    """Convert a FleetManifest back to canonical JSON-serializable dict."""
    return {
        "schema_version": manifest.schema_version,
        "images": [_serialize_image_spec(img) for img in manifest.images],
        "skip_paths": list(manifest.skip_paths),
    }


def write_text_atomic(path: Path, content: str, mode: int | None = None) -> None:
    """Write text atomically into path via temp file in same directory + os.replace."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(content)
        if mode is not None:
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def save_manifest_atomic(manifest: FleetManifest, path: Path) -> None:
    """Atomically write a validated FleetManifest to disk."""
    rendered = json.dumps(manifest_to_dict(manifest), indent=2) + "\n"
    write_text_atomic(path, rendered)
