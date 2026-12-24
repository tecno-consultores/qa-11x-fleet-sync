# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Auditable Markdown rotation report renderer and atomic SEC-PATH-01 writer."""

from __future__ import annotations

import re
from pathlib import Path, PurePosixPath

from fleet_sync.manifest import ManifestError, validate_contained_path, write_text_atomic
from fleet_sync.rotator import RotationError, RotationSummary

_SECRET_RE = re.compile(
    r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{12,}\b|"
    r"\bsk_(?:live|test)_[A-Za-z0-9]{12,}\b|"
    r"\bBearer\s+[A-Za-z0-9._-]{12,}\b",
    re.IGNORECASE,
)


def _redact_md_cell(text: str) -> str:
    redacted = _SECRET_RE.sub("[REDACTED]", text)
    return redacted.replace("|", "\\|").replace("\r", " ").replace("\n", " ").strip()


def render_rotation_markdown(summary: RotationSummary) -> str:
    """Render an auditable multi-repo Markdown summary of a rotation run."""
    lines = [
        f"# QA-11X Fleet Rotation Report (`{summary.mode}`)",
        "",
        f"- **Certified:** `{summary.certified}`",
        f"- **Manifest Updated:** `{summary.manifest_updated}`",
        f"- **Files Scanned:** `{summary.files_scanned}`",
        f"- **Files Changed:** `{summary.files_changed}`",
        f"- **Total Replacements:** `{summary.total_replacements}`",
        "",
    ]
    if not summary.changes:
        lines.append("_No pending or applied digest replacements._")
        return "\n".join(lines) + "\n"
    lines.extend(
        [
            "| Repository | File | Replacements | Details |",
            "| :--- | :--- | ---: | :--- |",
        ]
    )
    for change in summary.changes:
        repo_name = _redact_md_cell(Path(change.repo_root).name or change.repo_root)
        rel_path = _redact_md_cell(change.relative_path)
        details = _redact_md_cell("; ".join(change.details))
        lines.append(f"| `{repo_name}` | `{rel_path}` | {change.replacements} | {details} |")
    return "\n".join(lines) + "\n"


def _assert_no_symlink_ancestors(target: Path, stop_at: Path | None) -> None:
    if target.is_symlink():
        raise RotationError(f"SEC-PATH-01 symlink rejected for --report-md: {target}")
    for parent in target.parents:
        if parent.is_symlink():
            raise RotationError(f"SEC-PATH-01 parent symlink rejected for --report-md: {parent}")
        if parent == stop_at:
            break


def _is_unsafe_report_raw(raw: str) -> bool:
    if not raw.strip() or "\x00" in raw:
        return True
    return ".." in PurePosixPath(raw.replace("\\", "/")).parts


def _contain_report_path(candidate: Path, root_real: Path | None) -> Path:
    if root_real is None:
        return candidate.resolve()
    try:
        return validate_contained_path(root_real, candidate)
    except ManifestError as exc:
        raise RotationError(str(exc)) from exc


def _validate_report_target(report_path: Path, allowed_root: Path | None) -> Path:
    if _is_unsafe_report_raw(str(report_path)):
        raise RotationError(f"SEC-PATH-01 unsafe --report-md path rejected: {str(report_path)!r}")
    root_real = allowed_root.resolve() if allowed_root is not None else None
    candidate = report_path if report_path.is_absolute() else Path.cwd() / report_path
    _assert_no_symlink_ancestors(candidate, root_real)
    return _contain_report_path(candidate, root_real)


def write_rotation_report_md(
    summary: RotationSummary,
    report_path: Path,
    *,
    allowed_root: Path | None = None,
) -> Path:
    """Atomically write a Markdown rotation summary report under SEC-PATH-01."""
    safe_target = _validate_report_target(report_path, allowed_root)
    write_text_atomic(safe_target, render_rotation_markdown(summary))
    return safe_target
