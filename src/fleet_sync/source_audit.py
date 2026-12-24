# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Offline source-directory and docker-bake.hcl matrix auditor (SEC-PATH-01)."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fleet_sync.manifest import FleetManifest, ManifestError, validate_contained_path

_TARGET_RE = re.compile(r'^\s*target\s+"([A-Za-z0-9._-]+)"\s*\{', re.MULTILINE)
_MATRIX_KEY_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*=\s*\[([^\]]+)\]", re.MULTILINE)
_QUOTED_ITEM_RE = re.compile(r'"([A-Za-z0-9._-]+)"')
_BUILDQA_PATH_RE = re.compile(r"(?:^|[\s\"'/])([A-Za-z0-9._-]+/docker-bake\.hcl)")


class SourceAuditError(ValueError):
    """Raised when docker-qa source directory fails SEC-PATH-01 containment."""


@dataclass(frozen=True)
class MatrixTargetEntry:
    """Secondary LTS/version matrix declaration discovered in docker-bake.hcl."""

    source_dir: str
    target: str
    axis: str
    values: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize matrix target record to JSON-ready dict."""
        return {
            "source_dir": self.source_dir,
            "target": self.target,
            "axis": self.axis,
            "values": list(self.values),
        }


@dataclass(frozen=True)
class SourceAuditReport:
    """Result of cross-checking fleet-manifest.json against local docker-qa sources."""

    ok: bool
    docker_qa_dir: str
    checked_images: int
    include_matrix: bool
    missing_source_dirs: tuple[str, ...]
    orphan_source_dirs: tuple[str, ...]
    broken_buildqa_refs: tuple[str, ...]
    matrix_targets: tuple[MatrixTargetEntry, ...]
    issues: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize source audit report to JSON-ready dict."""
        return {
            "ok": self.ok,
            "docker_qa_dir": self.docker_qa_dir,
            "checked_images": self.checked_images,
            "include_matrix": self.include_matrix,
            "missing_source_dirs": list(self.missing_source_dirs),
            "orphan_source_dirs": list(self.orphan_source_dirs),
            "broken_buildqa_refs": list(self.broken_buildqa_refs),
            "matrix_targets": [entry.to_dict() for entry in self.matrix_targets],
            "issues": list(self.issues),
        }


def _validate_docker_qa_root(docker_qa_dir: Path) -> Path:
    if docker_qa_dir.is_symlink() or not docker_qa_dir.is_dir():
        raise SourceAuditError(
            f"docker-qa directory missing or symlink rejected (SEC-PATH-01): {docker_qa_dir}"
        )
    return docker_qa_dir.resolve()


def _is_safe_child_name(rel_name: str) -> bool:
    bad_sep = "/" in rel_name or "\\" in rel_name
    return not bad_sep and rel_name not in ("", ".", "..")


def _validate_child_dir(root: Path, rel_name: str) -> Path | None:
    if not _is_safe_child_name(rel_name):
        raise SourceAuditError(f"Invalid source_dir name (SEC-PATH-01): {rel_name!r}")
    candidate = root / rel_name
    if candidate.is_symlink():
        raise SourceAuditError(f"Symlink source_dir rejected (SEC-PATH-01): {rel_name!r}")
    if not candidate.is_dir():
        return None
    try:
        return validate_contained_path(root, candidate)
    except ManifestError as exc:
        raise SourceAuditError(str(exc)) from exc


_IGNORED_MATRIX_AXES: frozenset[str] = frozenset({"tags", "platforms", "targets"})


def _build_matrix_entry(
    source_dir: str, primary_target: str, axis: str, raw_list: str
) -> MatrixTargetEntry | None:
    if axis.lower() in _IGNORED_MATRIX_AXES:
        return None
    vals = tuple(_QUOTED_ITEM_RE.findall(raw_list))
    if not vals:
        return None
    return MatrixTargetEntry(source_dir=source_dir, target=primary_target, axis=axis, values=vals)


def _extract_matrix_entries(source_dir: str, bake_text: str) -> list[MatrixTargetEntry]:
    if "matrix" not in bake_text:
        return []
    targets = _TARGET_RE.findall(bake_text)
    primary_target = targets[0] if targets else "default"
    return [
        entry
        for axis, raw_list in _MATRIX_KEY_RE.findall(bake_text)
        if (entry := _build_matrix_entry(source_dir, primary_target, axis, raw_list)) is not None
    ]


def _is_buildable_child(entry: Path) -> bool:
    if entry.is_symlink() or not entry.is_dir():
        return False
    return (entry / "docker-bake.hcl").is_file() or (entry / "Dockerfile").is_file()


def _find_orphan_dirs(root: Path, declared_dirs: set[str]) -> list[str]:
    orphans: list[str] = []
    for entry in sorted(root.iterdir(), key=lambda p: p.name):
        if entry.name.startswith(".") or entry.name in declared_dirs:
            continue
        if _is_buildable_child(entry):
            orphans.append(entry.name)
    return orphans


def _audit_buildqa_script(root: Path) -> list[str]:
    script = root / "buildqa.sh"
    if script.is_symlink():
        raise SourceAuditError("Symlink buildqa.sh rejected (SEC-PATH-01).")
    if not script.is_file():
        return []
    text = script.read_text(encoding="utf-8")
    broken: list[str] = []
    for rel_bake in sorted(set(_BUILDQA_PATH_RE.findall(text))):
        if not (root / rel_bake).is_file():
            broken.append(rel_bake)
    return broken


def _audit_manifest_source(
    root: Path,
    src_name: str,
    include_matrix: bool,
) -> tuple[bool, list[MatrixTargetEntry]]:
    resolved = _validate_child_dir(root, src_name)
    if resolved is None:
        return False, []
    bake_file = resolved / "docker-bake.hcl"
    if include_matrix and bake_file.is_file() and not bake_file.is_symlink():
        return True, _extract_matrix_entries(src_name, bake_file.read_text(encoding="utf-8"))
    return True, []


def _collect_issues(missing: list[str], orphans: list[str], broken_refs: list[str]) -> list[str]:
    issues = [f"missing_source_dir:{name}" for name in missing]
    issues.extend(f"orphan_source_dir:{name}" for name in orphans)
    issues.extend(f"broken_buildqa_ref:{ref}" for ref in broken_refs)
    return issues


def audit_docker_qa_sources(
    manifest: FleetManifest,
    docker_qa_dir: Path,
    *,
    include_matrix: bool = False,
) -> SourceAuditReport:
    """Cross-check fleet-manifest.json source_dir entries against local docker-qa tree."""
    root = _validate_docker_qa_root(docker_qa_dir)
    declared_dirs = sorted({img.source_dir for img in manifest.images if img.source_dir})
    missing: list[str] = []
    matrix_entries: list[MatrixTargetEntry] = []
    for src_name in declared_dirs:
        exists, entries = _audit_manifest_source(root, src_name, include_matrix)
        if not exists:
            missing.append(src_name)
        matrix_entries.extend(entries)
    orphans = _find_orphan_dirs(root, set(declared_dirs))
    broken_refs = _audit_buildqa_script(root)
    issues = _collect_issues(missing, orphans, broken_refs)
    return SourceAuditReport(
        ok=not issues,
        docker_qa_dir=root.as_posix(),
        checked_images=len(manifest.images),
        include_matrix=include_matrix,
        missing_source_dirs=tuple(missing),
        orphan_source_dirs=tuple(orphans),
        broken_buildqa_refs=tuple(broken_refs),
        matrix_targets=tuple(matrix_entries),
        issues=tuple(issues),
    )
