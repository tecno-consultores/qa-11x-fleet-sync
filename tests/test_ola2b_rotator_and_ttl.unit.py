# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""Direct tests for cert_cache 3-phase TTL, load_strict_json dup-keys & rotator atomic updates."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fleet_sync.cert_cache import (
    ContractError,
    ImageCertification,
    load_and_verify_certification,
    write_certification_report,
)
from fleet_sync.manifest import ManifestError, load_strict_json, write_text_atomic
from fleet_sync.rotator import (
    RotationTarget,
    _apply_full_digest_pattern,
    _apply_short_prefix_patterns,
)


def test_cert_cache_three_phase_temporal_ttl(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """3-phase temporal test: Fresh (0s) -> Active (12h) -> Expired (25h) fails closed."""
    monkeypatch.setenv("FLEET_SIGNING_KEY", "test-hmac-key-for-3-phase-ttl")
    cache_file = tmp_path / "fleet-certification.json"
    manifest_sha = "sha256:" + ("a" * 64)
    t0 = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    certs = [
        ImageCertification(
            id="base-python-uv",
            repo="sinfallas/base-python-uv",
            tag="3.15",
            digest="sha256:" + ("b" * 64),
            status="PASSED",
            non_root_ok=True,
            probes_passed=2,
            probes_total=2,
            trivy_high=0,
            trivy_critical=0,
            trivy_ok=True,
        )
    ]

    write_certification_report(cache_file, manifest_sha, certs, certified_at=t0)

    # Phase 1: Fresh (t0 + 10s) -> PASS
    r_fresh = load_and_verify_certification(
        cache_file,
        expected_manifest_sha256=manifest_sha,
        max_age_seconds=86400,
        now=t0 + timedelta(seconds=10),
    )
    assert r_fresh.manifest_sha256 == manifest_sha

    # Phase 2: Mid-window (t0 + 12h) -> PASS
    r_mid = load_and_verify_certification(
        cache_file,
        expected_manifest_sha256=manifest_sha,
        max_age_seconds=86400,
        now=t0 + timedelta(hours=12),
    )
    assert "base-python-uv" in r_mid.results

    # Phase 3: Expired (t0 + 25h) -> FAIL CLOSED
    with pytest.raises(ContractError, match="expired"):
        load_and_verify_certification(
            cache_file,
            expected_manifest_sha256=manifest_sha,
            max_age_seconds=86400,
            now=t0 + timedelta(hours=25),
        )


def test_load_strict_json_rejects_duplicate_keys_and_atomic_write_concurrency(
    tmp_path: Path,
) -> None:
    """High fan-in load_strict_json rejects dup keys; write_text_atomic is thread-safe."""
    with pytest.raises(ManifestError):
        load_strict_json('{"a": 1, "a": 2}', source="dup.json")

    target = tmp_path / "shared.txt"

    def _writer(idx: int) -> None:
        write_text_atomic(target, f"payload-{idx}\n", mode=0o600)

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_writer, range(12)))

    content = target.read_text(encoding="utf-8")
    assert content.startswith("payload-")
    assert content.endswith("\n")


def test_rotator_full_and_short_prefix_patterns() -> None:
    """Direct rotator pattern tests verify full digest + short-prefix atomic rewriting."""
    old_d = "sha256:" + ("1" * 64)
    new_d = "sha256:" + ("2" * 64)
    target = RotationTarget(
        image_id="py-base",
        repo="sinfallas/base-python-uv",
        tag="3.15",
        old_digest=old_d,
        new_digest=new_d,
        allow_tagless=False,
        short_prefix_patterns=("@sha256:111111111111...",),
    )
    doc = f"image: sinfallas/base-python-uv:3.15@{old_d}\ndoc: @sha256:111111111111...\n"
    updated, cnt1, _ = _apply_full_digest_pattern(doc, target)
    assert cnt1 == 1
    assert new_d in updated

    updated2, cnt2, _ = _apply_short_prefix_patterns(updated, target)
    assert cnt2 == 1
    assert "@sha256:222222222222..." in updated2
