# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Deterministic fleet.lock.json exporter with SHA-256 & optional HMAC-SHA256 sidecars."""

from __future__ import annotations

import hashlib
import hmac
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fleet_sync.cert_cache import HMAC_PREFIX, resolve_signing_key
from fleet_sync.contracts import (
    CertificationReport,
    ContractError,
    load_and_verify_certification,
    resolve_default_cert_cache,
)
from fleet_sync.manifest import (
    FleetManifest,
    ImageSpec,
    ManifestError,
    compute_manifest_sha256,
    load_manifest,
    write_text_atomic,
)

LOCKFILE_SCHEMA_VERSION = "1.0"
SHA256_SIDECAR_SUFFIX = ".sha256"
HMAC_SIDECAR_SUFFIX = ".hmac"


@dataclass(frozen=True)
class LockfileExportResult:
    """Result returned after exporting a deterministic fleet.lock.json."""

    output_path: str
    lockfile_sha256: str
    manifest_sha256: str
    image_count: int
    certified_at: str | None
    sha256_sidecar_path: str = ""
    hmac_sidecar_path: str | None = None
    hmac_sha256: str | None = None
    cosign_sidecar_path: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """Serialize export summary to JSON-ready dict."""
        payload: dict[str, Any] = {
            "output_path": self.output_path,
            "lockfile_sha256": self.lockfile_sha256,
            "manifest_sha256": self.manifest_sha256,
            "image_count": self.image_count,
            "certified_at": self.certified_at,
            "sha256_sidecar_path": self.sha256_sidecar_path,
            "hmac_sidecar_path": self.hmac_sidecar_path,
            "hmac_sha256": self.hmac_sha256,
        }
        if self.cosign_sidecar_path is not None:
            payload["cosign_sidecar_path"] = self.cosign_sidecar_path
        return payload


def sidecar_sha256_path(lockfile_path: Path) -> Path:
    """Return canonical deterministic SHA-256 sidecar path for a lockfile."""
    return lockfile_path.with_name(f"{lockfile_path.name}{SHA256_SIDECAR_SUFFIX}")


def sidecar_hmac_path(lockfile_path: Path) -> Path:
    """Return canonical optional HMAC-SHA256 attestation sidecar path for a lockfile."""
    return lockfile_path.with_name(f"{lockfile_path.name}{HMAC_SIDECAR_SUFFIX}")


def compute_lockfile_hmac(raw_bytes: bytes, signing_key: str) -> str:
    """Compute keyed HMAC-SHA256 attestation over exact lockfile bytes."""
    digest = hmac.new(signing_key.encode("utf-8"), raw_bytes, hashlib.sha256).hexdigest()
    return f"{HMAC_PREFIX}{digest}"


def _write_lockfile_sidecars(
    output_path: Path,
    raw_bytes: bytes,
    hex_digest: str,
) -> tuple[Path, Path | None, str | None]:
    sha_path = sidecar_sha256_path(output_path)
    write_text_atomic(sha_path, f"{hex_digest}  {output_path.name}\n")
    signing_key = resolve_signing_key()
    if signing_key is None:
        return sha_path, None, None
    hmac_tag = compute_lockfile_hmac(raw_bytes, signing_key)
    hmac_path = sidecar_hmac_path(output_path)
    write_text_atomic(hmac_path, f"{hmac_tag}  {output_path.name}\n", mode=0o600)
    return sha_path, hmac_path, hmac_tag


def _verify_sha256_sidecar(lockfile_path: Path, raw_bytes: bytes) -> str:
    sha_path = sidecar_sha256_path(lockfile_path)
    if not sha_path.is_file():
        raise ManifestError(f"Lockfile SHA-256 sidecar not found: {sha_path}")
    actual_hex = hashlib.sha256(raw_bytes).hexdigest()
    expected_line = f"{actual_hex}  {lockfile_path.name}\n"
    stored_line = sha_path.read_text(encoding="utf-8")
    if not hmac.compare_digest(stored_line, expected_line):
        raise ManifestError(f"Lockfile SHA-256 sidecar mismatch: {sha_path}")
    return f"sha256:{actual_hex}"


def _resolve_hmac_inputs(
    hmac_path: Path,
    signing_key: str | None,
) -> tuple[str, str] | None:
    has_sidecar = hmac_path.is_file()
    if not has_sidecar and signing_key is None:
        return None
    if not has_sidecar:
        raise ManifestError(f"Lockfile HMAC sidecar required but missing: {hmac_path}")
    if signing_key is None:
        raise ManifestError(f"FLEET_SIGNING_KEY required to verify HMAC sidecar: {hmac_path}")
    return hmac_path.read_text(encoding="utf-8"), signing_key


def _verify_hmac_sidecar(
    lockfile_path: Path,
    raw_bytes: bytes,
    signing_key: str | None,
) -> str | None:
    hmac_path = sidecar_hmac_path(lockfile_path)
    resolved = _resolve_hmac_inputs(hmac_path, signing_key)
    if resolved is None:
        return None
    stored_line, key = resolved
    expected_tag = compute_lockfile_hmac(raw_bytes, key)
    expected_line = f"{expected_tag}  {lockfile_path.name}\n"
    if not hmac.compare_digest(stored_line, expected_line):
        raise ManifestError(f"Lockfile HMAC sidecar mismatch: {hmac_path}")
    return expected_tag


def verify_lockfile_sidecars(
    lockfile_path: Path,
    signing_key: str | None = None,
) -> tuple[str, str | None]:
    """Fail-closed verifier for deterministic .sha256 and optional .hmac lockfile sidecars."""
    if not lockfile_path.is_file():
        raise ManifestError(f"Lockfile not found: {lockfile_path}")
    raw_bytes = lockfile_path.read_bytes()
    lock_sha = _verify_sha256_sidecar(lockfile_path, raw_bytes)
    effective_key = resolve_signing_key(signing_key)
    hmac_tag = _verify_hmac_sidecar(lockfile_path, raw_bytes, effective_key)
    return lock_sha, hmac_tag


def _try_load_certification(cache_path: Path, manifest_sha: str) -> CertificationReport | None:
    try:
        return load_and_verify_certification(cache_path, expected_manifest_sha256=manifest_sha)
    except ContractError:
        return None


def _is_spec_certified(spec: ImageSpec, cert: CertificationReport | None) -> bool:
    if cert is None:
        return False
    entry = cert.results.get(spec.id)
    return entry is not None and entry.status == "PASSED" and entry.digest == spec.digest


def _serialize_lock_image(spec: ImageSpec, cert: CertificationReport | None) -> dict[str, Any]:
    entry: dict[str, Any] = {
        "id": spec.id,
        "group": spec.group,
        "repo": spec.repo,
        "tag": spec.tag,
        "digest": spec.digest,
        "platforms": sorted(spec.required_platforms),
        "certified": _is_spec_certified(spec, cert),
    }
    if spec.source_dir is not None:
        entry["source_dir"] = spec.source_dir
    return entry


def build_lockfile_payload(
    manifest: FleetManifest,
    manifest_sha256: str,
    cert: CertificationReport | None = None,
) -> dict[str, Any]:
    """Build deterministic fleet.lock.json payload sorted by image id."""
    ordered_specs = sorted(manifest.images, key=lambda spec: spec.id)
    return {
        "schema_version": LOCKFILE_SCHEMA_VERSION,
        "manifest_sha256": manifest_sha256,
        "certified_at": cert.certified_at if cert is not None else None,
        "images": [_serialize_lock_image(spec, cert) for spec in ordered_specs],
    }


def export_lockfile(
    manifest_path: Path,
    output_path: Path,
    cache_path: Path | None = None,
    group: str | None = None,
) -> LockfileExportResult:
    """Export deterministic fleet.lock.json + .sha256 (and optional .hmac) sidecars atomically."""
    if "\x00" in str(output_path):
        raise ManifestError("Invalid output path containing NUL byte")
    manifest = load_manifest(manifest_path).filter_group(group)
    manifest_sha = compute_manifest_sha256(manifest_path)
    effective_cache = cache_path if cache_path is not None else resolve_default_cert_cache()
    cert = _try_load_certification(effective_cache, manifest_sha)
    payload = build_lockfile_payload(manifest, manifest_sha, cert)
    rendered = json.dumps(payload, indent=2) + "\n"
    raw_bytes = rendered.encode("utf-8")
    write_text_atomic(output_path, rendered)
    hex_digest = hashlib.sha256(raw_bytes).hexdigest()
    sha_path, hmac_path, hmac_tag = _write_lockfile_sidecars(output_path, raw_bytes, hex_digest)
    return LockfileExportResult(
        output_path=str(output_path),
        lockfile_sha256=f"sha256:{hex_digest}",
        manifest_sha256=manifest_sha,
        image_count=len(manifest.images),
        certified_at=payload["certified_at"],
        sha256_sidecar_path=str(sha_path),
        hmac_sidecar_path=str(hmac_path) if hmac_path is not None else None,
        hmac_sha256=hmac_tag,
    )
