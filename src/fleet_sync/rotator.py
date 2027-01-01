# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Atomic @sha256 full-digest and short-prefix repository rotator."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import stat
import subprocess  # nosec B404
from collections import Counter
from dataclasses import dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Any

from fleet_sync.contracts import (
    CertificationReport,
    ContractError,
    ImageCertification,
    load_and_verify_certification,
    reanchor_certification_manifest,
    resolve_default_cert_cache,
)
from fleet_sync.manifest import (
    FleetManifest,
    ImageSpec,
    compute_manifest_sha256,
    load_manifest,
    save_manifest_atomic,
    validate_contained_path,
    write_text_atomic,
)


class RotationError(ValueError):
    """Raised when rotation security gates or path checks fail."""


@dataclass(frozen=True)
class RotationTarget:
    """Single image digest rotation specification."""

    image_id: str
    repo: str
    tag: str
    old_digest: str
    new_digest: str
    allow_tagless: bool
    short_prefix_patterns: tuple[str, ...]


@dataclass(frozen=True)
class FileChange:
    """Summary of replacements made or previewed in one repository file."""

    repo_root: str
    relative_path: str
    replacements: int
    details: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize file change record to JSON-ready dict."""
        return {
            "repo_root": self.repo_root,
            "relative_path": self.relative_path,
            "replacements": self.replacements,
            "details": list(self.details),
        }


@dataclass(frozen=True)
class RotationSummary:
    """Aggregate report of a dry-run or applied rotation across repositories."""

    mode: str
    certified: bool
    manifest_updated: bool
    files_scanned: int
    files_changed: int
    total_replacements: int
    changes: tuple[FileChange, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize rotation summary to JSON-ready dictionary."""
        return {
            "mode": self.mode,
            "certified": self.certified,
            "manifest_updated": self.manifest_updated,
            "files_scanned": self.files_scanned,
            "files_changed": self.files_changed,
            "total_replacements": self.total_replacements,
            "changes": [c.to_dict() for c in self.changes],
        }


@dataclass(frozen=True)
class RotateOptions:
    """Parameter object controlling repository rotation behavior."""

    manifest_path: Path
    repo_paths: tuple[Path, ...]
    apply: bool = False
    cache_path: Path | None = None


def _effective_cache_path(options: RotateOptions) -> Path:
    return options.cache_path if options.cache_path is not None else resolve_default_cert_cache()


def _build_digest_regex(target: RotationTarget) -> re.Pattern[str]:
    escaped_repo = re.escape(target.repo)
    escaped_tag = re.escape(target.tag)
    prefix = rf"(?:docker\.io/(?:library/)?)?{escaped_repo}"
    tag_part = rf"(?::{escaped_tag})?" if target.allow_tagless else rf":{escaped_tag}"
    return re.compile(rf"(?<![A-Za-z0-9._/-])({prefix}{tag_part}@)(sha256:[0-9a-f]{{64}})")


def _compute_new_short_prefix(old_pattern: str, new_digest: str) -> str:
    prefix_hex_len = len(old_pattern) - len("@sha256:") - len("...")
    new_hex = new_digest.split(":", 1)[1][:prefix_hex_len]
    return f"@sha256:{new_hex}..."


def _apply_full_digest_pattern(content: str, target: RotationTarget) -> tuple[str, int, list[str]]:
    pattern = _build_digest_regex(target)
    count = 0
    details: list[str] = []

    def _replace(match: re.Match[str]) -> str:
        nonlocal count
        prefix, found_digest = match.group(1), match.group(2)
        if found_digest == target.new_digest:
            return match.group(0)
        count += 1
        details.append(f"{target.image_id}: {found_digest[:19]} -> {target.new_digest[:19]}")
        return f"{prefix}{target.new_digest}"

    updated = pattern.sub(_replace, content)
    return updated, count, details


def _apply_short_prefix_patterns(
    content: str, target: RotationTarget
) -> tuple[str, int, list[str]]:
    updated = content
    count = 0
    details: list[str] = []
    for old_pat in target.short_prefix_patterns:
        new_pat = _compute_new_short_prefix(old_pat, target.new_digest)
        if old_pat == new_pat or old_pat not in updated:
            continue
        hits = updated.count(old_pat)
        updated = updated.replace(old_pat, new_pat)
        count += hits
        details.append(f"{target.image_id}: {old_pat} -> {new_pat}")
    return updated, count, details


def apply_targets_to_text(
    content: str, targets: tuple[RotationTarget, ...]
) -> tuple[str, int, tuple[str, ...]]:
    """Apply all rotation targets to a text document, returning (text, count, details)."""
    current = content
    total_hits = 0
    all_details: list[str] = []
    for target in targets:
        current, hits, details = _apply_full_digest_pattern(current, target)
        total_hits += hits
        all_details.extend(details)
        current, short_hits, short_details = _apply_short_prefix_patterns(current, target)
        total_hits += short_hits
        all_details.extend(short_details)
    return current, total_hits, tuple(all_details)


def _match_skip_glob(rel_posix: str, pattern: str) -> bool:
    if pattern.endswith("/**"):
        prefix = pattern[:-3].rstrip("/")
        return rel_posix == prefix or rel_posix.startswith(f"{prefix}/")
    return fnmatch.fnmatch(rel_posix, pattern)


def is_path_skipped(rel_posix: str, skip_paths: tuple[str, ...]) -> bool:
    """Return True if a repository-relative POSIX path matches skip_paths."""
    normalized = PurePosixPath(rel_posix).as_posix()
    return any(_match_skip_glob(normalized, pat) for pat in skip_paths)


def _decode_nul_paths(raw: bytes) -> list[str]:
    return sorted(
        item.decode("utf-8", errors="surrogateescape") for item in raw.split(b"\x00") if item
    )


def _list_git_tracked_files(repo_root: Path) -> list[str] | None:
    git_bin = shutil.which("git")
    if not git_bin or not (repo_root / ".git").exists():
        return None
    resolved_root = str(repo_root.resolve())
    try:
        proc = subprocess.run(  # nosec B603
            [
                git_bin,
                "-c",
                f"safe.directory={resolved_root}",
                "-C",
                resolved_root,
                "ls-files",
                "-z",
            ],
            capture_output=True,
            check=False,
            timeout=30,
        )
    except subprocess.TimeoutExpired as exc:
        raise RotationError(f"git ls-files timed out for {resolved_root}") from exc
    if proc.returncode != 0:
        detail = proc.stderr.decode("utf-8", errors="replace").strip()
        raise RotationError(f"git ls-files failed for {resolved_root}: {detail}")
    return _decode_nul_paths(proc.stdout)


def _walk_regular_files(repo_root: Path) -> list[str]:
    collected: list[str] = []
    for dirpath, dirnames, filenames in os.walk(repo_root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git")
        for filename in sorted(filenames):
            full = Path(dirpath) / filename
            collected.append(full.relative_to(repo_root).as_posix())
    return collected


def collect_repo_files(repo_root: Path) -> list[str]:
    """List relative paths inside repo_root via git ls-files or non-symlink tree walk."""
    tracked = _list_git_tracked_files(repo_root)
    return tracked if tracked is not None else _walk_regular_files(repo_root)


def _is_unsafe_rel_path(rel_posix: str) -> bool:
    bad_chars = "\x00" in rel_posix or rel_posix.startswith("/")
    return bad_chars or ".." in PurePosixPath(rel_posix).parts


def _decode_utf8_text(raw: bytes) -> str | None:
    if b"\x00" in raw[:8192]:
        return None
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _read_text_file_safe(repo_root: Path, rel_posix: str) -> tuple[Path, str] | None:
    if _is_unsafe_rel_path(rel_posix):
        raise RotationError(f"Unsafe repository path (SEC-PATH-01): {rel_posix!r}")
    candidate = repo_root / rel_posix
    if candidate.is_symlink() or not candidate.is_file():
        return None
    resolved = validate_contained_path(repo_root, candidate)
    decoded = _decode_utf8_text(resolved.read_bytes())
    return (resolved, decoded) if decoded is not None else None


def _allow_tagless_for_spec(spec: ImageSpec, repo_counts: Counter[str]) -> bool:
    return repo_counts[spec.repo] == 1 or spec.tag == "latest"


def _validate_certified_entry(spec: ImageSpec, cert_entry: ImageCertification) -> None:
    if cert_entry.status != "PASSED":
        raise RotationError(
            f"Certification for {spec.id!r} did not pass (status={cert_entry.status})"
        )
    if cert_entry.repo != spec.repo or cert_entry.tag != spec.tag:
        raise RotationError(f"Certification repo/tag mismatch for {spec.id!r}")


def _ensure_all_certs_passed(cert: CertificationReport) -> None:
    failed = [cid for cid, entry in cert.results.items() if entry.status != "PASSED"]
    if failed:
        joined = ", ".join(sorted(failed))
        raise RotationError(f"Refusing promotion: failed certification(s): {joined}")


def _make_rotation_target(
    spec: ImageSpec, new_digest: str, repo_counts: Counter[str]
) -> RotationTarget:
    return RotationTarget(
        image_id=spec.id,
        repo=spec.repo,
        tag=spec.tag,
        old_digest=spec.digest,
        new_digest=new_digest,
        allow_tagless=_allow_tagless_for_spec(spec, repo_counts),
        short_prefix_patterns=spec.short_prefix_patterns,
    )


def _build_certified_targets(
    manifest: FleetManifest, cert: CertificationReport
) -> tuple[RotationTarget, ...]:
    _ensure_all_certs_passed(cert)
    repo_counts = Counter(img.repo for img in manifest.images)
    targets: list[RotationTarget] = []
    for spec in manifest.images:
        cert_entry = cert.results.get(spec.id)
        if cert_entry is None:
            continue
        _validate_certified_entry(spec, cert_entry)
        targets.append(_make_rotation_target(spec, cert_entry.digest, repo_counts))
    if not targets:
        raise RotationError("Certification cache contains zero matching PASSED images to promote")
    return tuple(targets)


def _dry_run_digest(spec: ImageSpec, cert: CertificationReport | None) -> str:
    entry = cert.results.get(spec.id) if cert is not None else None
    if entry is not None and entry.status == "PASSED":
        return entry.digest
    return spec.digest


def _build_dry_run_targets(
    manifest: FleetManifest, cert: CertificationReport | None
) -> tuple[RotationTarget, ...]:
    repo_counts = Counter(img.repo for img in manifest.images)
    return tuple(
        _make_rotation_target(spec, _dry_run_digest(spec, cert), repo_counts)
        for spec in manifest.images
    )


def _resolve_rotation_plan(
    manifest: FleetManifest, options: RotateOptions
) -> tuple[tuple[RotationTarget, ...], bool, CertificationReport | None]:
    manifest_sha = compute_manifest_sha256(options.manifest_path)
    cache_path = _effective_cache_path(options)
    if options.apply:
        try:
            cert = load_and_verify_certification(cache_path, expected_manifest_sha256=manifest_sha)
        except ContractError as exc:
            raise RotationError(f"Certification gate blocked --apply: {exc}") from exc
        return _build_certified_targets(manifest, cert), True, cert
    try:
        cert = load_and_verify_certification(cache_path, expected_manifest_sha256=manifest_sha)
        return _build_dry_run_targets(manifest, cert), True, cert
    except ContractError:
        return _build_dry_run_targets(manifest, None), False, None


def _update_spec_for_target(spec: ImageSpec, target_map: dict[str, RotationTarget]) -> ImageSpec:
    target = target_map.get(spec.id)
    if target is None or target.new_digest == spec.digest:
        return spec
    new_shorts = tuple(
        _compute_new_short_prefix(pat, target.new_digest) for pat in spec.short_prefix_patterns
    )
    return replace(spec, digest=target.new_digest, short_prefix_patterns=new_shorts)


def _maybe_update_manifest(
    manifest: FleetManifest, targets: tuple[RotationTarget, ...], manifest_path: Path
) -> bool:
    target_map = {t.image_id: t for t in targets}
    new_images = tuple(_update_spec_for_target(spec, target_map) for spec in manifest.images)
    if new_images == manifest.images:
        return False
    updated = replace(manifest, images=new_images)
    save_manifest_atomic(updated, manifest_path)
    return True


def _process_single_file(
    repo_root: Path,
    rel_posix: str,
    targets: tuple[RotationTarget, ...],
    apply: bool,
) -> tuple[bool, FileChange | None]:
    loaded = _read_text_file_safe(repo_root, rel_posix)
    if loaded is None:
        return False, None
    resolved_path, original = loaded
    updated, hits, details = apply_targets_to_text(original, targets)
    if hits == 0:
        return True, None
    if apply:
        mode = stat.S_IMODE(resolved_path.stat().st_mode)
        write_text_atomic(resolved_path, updated, mode=mode)
    return True, FileChange(str(repo_root), rel_posix, hits, details)


def _process_single_repo(
    repo_root: Path,
    targets: tuple[RotationTarget, ...],
    skip_paths: tuple[str, ...],
    apply: bool,
) -> tuple[int, list[FileChange]]:
    if not repo_root.is_dir():
        raise RotationError(f"Target repository path is not a directory: {repo_root}")
    scanned = 0
    changes: list[FileChange] = []
    for rel_posix in collect_repo_files(repo_root):
        if is_path_skipped(rel_posix, skip_paths):
            continue
        was_scanned, change = _process_single_file(repo_root, rel_posix, targets, apply)
        scanned += int(was_scanned)
        if change is not None:
            changes.append(change)
    return scanned, changes


def _scan_all_repos(
    options: RotateOptions,
    targets: tuple[RotationTarget, ...],
    skip_paths: tuple[str, ...],
) -> tuple[int, list[FileChange]]:
    total_scanned = 0
    all_changes: list[FileChange] = []
    for repo in options.repo_paths:
        scanned, changes = _process_single_repo(repo, targets, skip_paths, options.apply)
        total_scanned += scanned
        all_changes.extend(changes)
    return total_scanned, all_changes


def _apply_manifest_and_reanchor(
    manifest: FleetManifest,
    targets: tuple[RotationTarget, ...],
    options: RotateOptions,
    cert: CertificationReport | None,
) -> bool:
    if not options.apply:
        return False
    manifest_updated = _maybe_update_manifest(manifest, targets, options.manifest_path)
    if manifest_updated and cert is not None:
        new_manifest_sha = compute_manifest_sha256(options.manifest_path)
        reanchor_certification_manifest(_effective_cache_path(options), cert, new_manifest_sha)
    return manifest_updated


def rotate_repositories(options: RotateOptions) -> RotationSummary:
    """Preview (--dry-run) or atomically apply (--apply) digest rotations across repos."""
    if not options.repo_paths:
        raise RotationError("At least one --repo path is required")
    manifest = load_manifest(options.manifest_path)
    targets, certified, cert = _resolve_rotation_plan(manifest, options)
    total_scanned, all_changes = _scan_all_repos(options, targets, manifest.skip_paths)
    manifest_updated = _apply_manifest_and_reanchor(manifest, targets, options, cert)
    return RotationSummary(
        mode="apply" if options.apply else "dry-run",
        certified=certified,
        manifest_updated=manifest_updated,
        files_scanned=total_scanned,
        files_changed=len(all_changes),
        total_replacements=sum(item.replacements for item in all_changes),
        changes=tuple(all_changes),
    )
