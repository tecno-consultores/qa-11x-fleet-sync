# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Deterministic fleet.lock.json exporter with SHA-256 summary digest."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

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


@dataclass(frozen=True)
class LockfileExportResult:
    """Result returned after exporting a deterministic fleet.lock.json."""

    output_path: str
    lockfile_sha256: str
    manifest_sha256: str
    image_count: int
    certified_at: str | None

    def to_dict(self) -> dict[str, Any]:
        """Serialize export summary to JSON-ready dict."""
        return {
            "output_path": self.output_path,
            "lockfile_sha256": self.lockfile_sha256,
            "manifest_sha256": self.manifest_sha256,
            "image_count": self.image_count,
            "certified_at": self.certified_at,
        }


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
    """Export deterministic fleet.lock.json atomically and return its SHA-256."""
    if "\x00" in str(output_path):
        raise ManifestError("Invalid output path containing NUL byte")
    manifest = load_manifest(manifest_path).filter_group(group)
    manifest_sha = compute_manifest_sha256(manifest_path)
    effective_cache = cache_path if cache_path is not None else resolve_default_cert_cache()
    cert = _try_load_certification(effective_cache, manifest_sha)
    payload = build_lockfile_payload(manifest, manifest_sha, cert)
    rendered = json.dumps(payload, indent=2) + "\n"
    write_text_atomic(output_path, rendered)
    lock_sha = f"sha256:{hashlib.sha256(rendered.encode('utf-8')).hexdigest()}"
    return LockfileExportResult(
        output_path=str(output_path),
        lockfile_sha256=lock_sha,
        manifest_sha256=manifest_sha,
        image_count=len(manifest.images),
        certified_at=payload["certified_at"],
    )
