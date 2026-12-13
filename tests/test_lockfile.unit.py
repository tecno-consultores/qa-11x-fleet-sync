# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.lockfile."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fleet_sync.contracts import ImageCertification, write_certification_report
from fleet_sync.lockfile import export_lockfile
from fleet_sync.manifest import (
    FleetManifest,
    ImageSpec,
    ManifestError,
    TrivyGate,
    compute_manifest_sha256,
    save_manifest_atomic,
)

DIGEST_1 = "sha256:" + "1" * 64
DIGEST_2 = "sha256:" + "2" * 64


def _write_manifest(path: Path) -> None:
    manifest = FleetManifest(
        schema_version="1.0",
        images=(
            ImageSpec(
                id="z-img",
                repo="sinfallas/base-rust",
                tag="stable",
                digest=DIGEST_2,
                required_platforms=("linux/arm64", "linux/amd64"),
                require_non_root=True,
                trivy_gate=TrivyGate(),
                group="qa-11x",
                source_dir="base-rust",
            ),
            ImageSpec(
                id="a-img",
                repo="alpine",
                tag="3.21",
                digest=DIGEST_1,
                required_platforms=("linux/amd64",),
                require_non_root=False,
                trivy_gate=TrivyGate(),
                group="third-party",
            ),
        ),
        skip_paths=(),
    )
    save_manifest_atomic(manifest, path)


def test_export_lockfile_deterministic_with_and_without_cert(tmp_path: Path) -> None:
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_manifest(manifest_path)
    out_path = tmp_path / "dist" / "fleet.lock.json"
    cache_path = tmp_path / ".agents" / ".cache" / "fleet-certification.json"

    res_uncert = export_lockfile(manifest_path, out_path, cache_path=cache_path)
    assert res_uncert.image_count == 2
    assert res_uncert.certified_at is None
    assert res_uncert.to_dict()["output_path"] == str(out_path)
    data = json.loads(out_path.read_text(encoding="utf-8"))
    assert [img["id"] for img in data["images"]] == ["a-img", "z-img"]
    assert data["images"][1]["platforms"] == ["linux/amd64", "linux/arm64"]
    assert all(img["certified"] is False for img in data["images"])

    manifest_sha = compute_manifest_sha256(manifest_path)
    now = datetime.now(UTC)
    write_certification_report(
        cache_path,
        manifest_sha,
        [
            ImageCertification(
                id="a-img",
                repo="alpine",
                tag="3.21",
                digest=DIGEST_1,
                status="PASSED",
                non_root_ok=True,
                probes_passed=0,
                probes_total=0,
                trivy_high=0,
                trivy_critical=0,
                trivy_ok=True,
            )
        ],
        certified_at=now,
    )
    res_cert = export_lockfile(manifest_path, out_path, cache_path=cache_path)
    assert res_cert.certified_at is not None
    cert_data = json.loads(out_path.read_text(encoding="utf-8"))
    assert cert_data["images"][0]["certified"] is True
    assert cert_data["images"][1]["certified"] is False
    assert cert_data["images"][1]["source_dir"] == "base-rust"

    qa_only = export_lockfile(manifest_path, out_path, cache_path=cache_path, group="qa-11x")
    assert qa_only.image_count == 1


def test_export_lockfile_rejects_nul_byte(tmp_path: Path) -> None:
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_manifest(manifest_path)
    with pytest.raises(ManifestError, match="NUL byte"):
        export_lockfile(manifest_path, Path("bad\x00path.json"))
