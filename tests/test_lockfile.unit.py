# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.lockfile."""

from __future__ import annotations

import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from fleet_sync.contracts import ImageCertification, write_certification_report
from fleet_sync.lockfile import (
    compute_lockfile_hmac,
    export_lockfile,
    sidecar_hmac_path,
    sidecar_sha256_path,
    verify_lockfile_sidecars,
)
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


def test_req_001_lockfile_schema_v10_contract_and_xdg_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-001/REQ-004: frozen fleet.lock.json v1.0 keys and XDG default cache lookup."""
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_manifest(manifest_path)
    xdg_dir = tmp_path / "xdg"
    monkeypatch.delenv("FLEET_SYNC_CACHE_DIR", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_dir))

    cache_path = xdg_dir / "qa-11x-fleet-sync" / "fleet-certification.json"
    manifest_sha = compute_manifest_sha256(manifest_path)
    write_certification_report(
        cache_path,
        manifest_sha,
        [
            ImageCertification(
                id="z-img",
                repo="sinfallas/base-rust",
                tag="stable",
                digest=DIGEST_2,
                status="PASSED",
                non_root_ok=True,
                probes_passed=0,
                probes_total=0,
                trivy_high=0,
                trivy_critical=0,
                trivy_ok=True,
            )
        ],
    )
    out_path = tmp_path / "fleet.lock.json"
    res = export_lockfile(manifest_path, out_path)
    assert res.certified_at is not None
    payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert set(payload.keys()) == {"schema_version", "manifest_sha256", "certified_at", "images"}
    assert payload["schema_version"] == "1.0"
    assert payload["images"][1]["certified"] is True
    assert set(payload["images"][1].keys()) == {
        "id",
        "group",
        "repo",
        "tag",
        "digest",
        "platforms",
        "certified",
        "source_dir",
    }
    assert "source_dir" not in payload["images"][0]
    assert res.manifest_sha256 == manifest_sha
    assert res.lockfile_sha256.startswith("sha256:")
    assert len(res.lockfile_sha256) == 71
    meta = res.to_dict()
    assert meta["lockfile_sha256"] == res.lockfile_sha256
    assert meta["manifest_sha256"] == manifest_sha
    assert meta["image_count"] == 2
    assert meta["certified_at"] == res.certified_at

    # FAILED or mismatched digest entry must stay certified=False
    write_certification_report(
        cache_path,
        manifest_sha,
        [
            ImageCertification(
                id="z-img",
                repo="sinfallas/base-rust",
                tag="stable",
                digest=DIGEST_1,
                status="PASSED",
                non_root_ok=True,
                probes_passed=0,
                probes_total=0,
                trivy_high=0,
                trivy_critical=0,
                trivy_ok=True,
            ),
            ImageCertification(
                id="a-img",
                repo="alpine",
                tag="3.21",
                digest=DIGEST_1,
                status="FAILED",
                non_root_ok=False,
                probes_passed=0,
                probes_total=0,
                trivy_high=1,
                trivy_critical=0,
                trivy_ok=False,
            ),
        ],
    )
    export_lockfile(manifest_path, out_path, cache_path=cache_path)
    uncert_payload = json.loads(out_path.read_text(encoding="utf-8"))
    assert all(img["certified"] is False for img in uncert_payload["images"])


def test_v100_lockfile_sha256_and_optional_hmac_sidecars(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-003: deterministic .sha256 sidecar and optional keyed FLEET_SIGNING_KEY .hmac."""
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_manifest(manifest_path)
    out_path = tmp_path / "dist" / "fleet.lock.json"
    cache_path = tmp_path / "missing-cert.json"

    monkeypatch.delenv("FLEET_SIGNING_KEY", raising=False)
    res_plain = export_lockfile(manifest_path, out_path, cache_path=cache_path)
    sha_sidecar = sidecar_sha256_path(out_path)
    hmac_sidecar = sidecar_hmac_path(out_path)
    assert res_plain.sha256_sidecar_path == str(sha_sidecar)
    assert res_plain.hmac_sidecar_path is None
    assert res_plain.hmac_sha256 is None
    assert sha_sidecar.is_file()
    assert not hmac_sidecar.exists()
    assert sha_sidecar.read_text(encoding="utf-8") == (
        f"{res_plain.lockfile_sha256.removeprefix('sha256:')}  fleet.lock.json\n"
    )
    verified_sha, verified_hmac = verify_lockfile_sidecars(out_path)
    assert verified_sha == res_plain.lockfile_sha256
    assert verified_hmac is None

    # Keyed HMAC attestation when FLEET_SIGNING_KEY is configured
    monkeypatch.setenv("FLEET_SIGNING_KEY", "test-signing-key-v100")
    res_signed = export_lockfile(manifest_path, out_path, cache_path=cache_path)
    assert res_signed.hmac_sidecar_path == str(hmac_sidecar)
    assert res_signed.hmac_sha256 is not None
    assert res_signed.hmac_sha256.startswith("hmac-sha256:")
    assert (hmac_sidecar.stat().st_mode & 0o777) == 0o600
    expected_tag = compute_lockfile_hmac(out_path.read_bytes(), "test-signing-key-v100")
    assert res_signed.hmac_sha256 == expected_tag
    assert res_signed.to_dict()["hmac_sha256"] == expected_tag
    v_sha, v_hmac = verify_lockfile_sidecars(out_path)
    assert v_sha == res_signed.lockfile_sha256
    assert v_hmac == expected_tag


def test_v100_lockfile_sidecar_tamper_and_missing_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-003: fail-closed rejection on missing/tampered .sha256 or .hmac sidecars."""
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_manifest(manifest_path)
    out_path = tmp_path / "fleet.lock.json"
    cache_path = tmp_path / "missing-cert.json"

    with pytest.raises(ManifestError, match="Lockfile not found"):
        verify_lockfile_sidecars(out_path)

    monkeypatch.setenv("FLEET_SIGNING_KEY", "test-key-alpha")
    export_lockfile(manifest_path, out_path, cache_path=cache_path)
    sha_sidecar = sidecar_sha256_path(out_path)
    hmac_sidecar = sidecar_hmac_path(out_path)

    # Wrong signing key fails closed
    with pytest.raises(ManifestError, match="HMAC sidecar mismatch"):
        verify_lockfile_sidecars(out_path, signing_key="wrong-key")

    # Missing key when .hmac exists fails closed
    monkeypatch.delenv("FLEET_SIGNING_KEY", raising=False)
    with pytest.raises(ManifestError, match="FLEET_SIGNING_KEY required"):
        verify_lockfile_sidecars(out_path)

    # Missing .hmac when signing key configured fails closed
    hmac_sidecar.unlink()
    with pytest.raises(ManifestError, match="HMAC sidecar required"):
        verify_lockfile_sidecars(out_path, signing_key="test-key-alpha")

    # Tampered .sha256 fails closed
    sha_sidecar.write_text("0" * 64 + "  fleet.lock.json\n", encoding="utf-8")
    with pytest.raises(ManifestError, match="SHA-256 sidecar mismatch"):
        verify_lockfile_sidecars(out_path)

    # Missing .sha256 fails closed
    sha_sidecar.unlink()
    with pytest.raises(ManifestError, match="SHA-256 sidecar not found"):
        verify_lockfile_sidecars(out_path)
