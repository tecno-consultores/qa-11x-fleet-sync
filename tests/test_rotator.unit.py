# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.rotator (atomic rotation, cert gate, SEC-PATH-01)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest

from fleet_sync.contracts import ImageCertification, write_certification_report
from fleet_sync.manifest import (
    FleetManifest,
    ImageSpec,
    TrivyGate,
    compute_manifest_sha256,
    load_manifest,
    save_manifest_atomic,
)
from fleet_sync.rotator import (
    RotateOptions,
    RotationError,
    is_path_skipped,
    rotate_repositories,
)

OLD_BASH = "sha256:" + "9" * 8 + "a" * 56
NEW_BASH = "sha256:" + "1" * 8 + "b" * 56
OLD_DOTNET11 = "sha256:" + "c" * 64
NEW_DOTNET11 = "sha256:" + "d" * 64
OLD_DOTNET10 = "sha256:" + "e" * 64


def _write_test_manifest(path: Path) -> FleetManifest:
    manifest = FleetManifest(
        schema_version="1.0",
        images=(
            ImageSpec(
                id="bash-qa",
                repo="sinfallas/base-bash-qa",
                tag="latest",
                digest=OLD_BASH,
                required_platforms=("linux/amd64", "linux/arm64"),
                require_non_root=True,
                trivy_gate=TrivyGate(),
                short_prefix_patterns=("@sha256:99999999...",),
            ),
            ImageSpec(
                id="dotnet-11",
                repo="sinfallas/base-dotnet",
                tag="11",
                digest=OLD_DOTNET11,
                required_platforms=("linux/amd64", "linux/arm64"),
                require_non_root=True,
                trivy_gate=TrivyGate(),
            ),
            ImageSpec(
                id="dotnet-10",
                repo="sinfallas/base-dotnet",
                tag="10",
                digest=OLD_DOTNET10,
                required_platforms=("linux/amd64", "linux/arm64"),
                require_non_root=True,
                trivy_gate=TrivyGate(),
            ),
        ),
        skip_paths=("CHANGELOG.md", "graphify-out/**"),
    )
    save_manifest_atomic(manifest, path)
    return manifest


def _seed_target_repo(repo_dir: Path) -> None:
    repo_dir.mkdir(parents=True, exist_ok=True)
    compose = repo_dir / "docker-compose.qa.yml"
    compose.write_text(
        f"bash: sinfallas/base-bash-qa@{OLD_BASH}\n"
        f"dotnet11: sinfallas/base-dotnet:11@{OLD_DOTNET11}\n"
        f"dotnet10: sinfallas/base-dotnet:10@{OLD_DOTNET10}\n",
        encoding="utf-8",
    )
    script = repo_dir / "run.sh"
    script.write_text(
        "#!/usr/bin/env bash\n"
        "# pinned @sha256:99999999...\n"
        f"echo sinfallas/base-bash-qa@{OLD_BASH}\n",
        encoding="utf-8",
    )
    script.chmod(0o755)
    (repo_dir / "CHANGELOG.md").write_text(
        f"history sinfallas/base-bash-qa@{OLD_BASH}\n", encoding="utf-8"
    )
    graph_dir = repo_dir / "graphify-out"
    graph_dir.mkdir()
    (graph_dir / "graph.json").write_text(json.dumps({"img": OLD_BASH}), encoding="utf-8")
    (repo_dir / "binary.bin").write_bytes(b"\x00\x01\x02" + OLD_BASH.encode("ascii"))
    (repo_dir / "latin1.dat").write_bytes(b"\xff\xfeinvalid")
    outside = repo_dir.parent / "outside_secret.txt"
    outside.write_text(f"sinfallas/base-bash-qa@{OLD_BASH}\n", encoding="utf-8")
    os.symlink(outside, repo_dir / "escape_link.txt")


def _write_cert(cache_path: Path, manifest_path: Path, status: str = "PASSED") -> None:
    sha = compute_manifest_sha256(manifest_path)
    certs = [
        ImageCertification(
            id="bash-qa",
            repo="sinfallas/base-bash-qa",
            tag="latest",
            digest=NEW_BASH,
            status=status,
            non_root_ok=True,
            probes_passed=0,
            probes_total=0,
            trivy_high=0,
            trivy_critical=0,
            trivy_ok=True,
        ),
        ImageCertification(
            id="dotnet-11",
            repo="sinfallas/base-dotnet",
            tag="11",
            digest=NEW_DOTNET11,
            status="PASSED",
            non_root_ok=True,
            probes_passed=0,
            probes_total=0,
            trivy_high=0,
            trivy_critical=0,
            trivy_ok=True,
        ),
    ]
    write_certification_report(cache_path, sha, certs)


def test_apply_blocked_without_valid_certification(tmp_path: Path) -> None:
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_test_manifest(manifest_path)
    repo_dir = tmp_path / "consumer"
    _seed_target_repo(repo_dir)
    cache_path = tmp_path / ".agents" / ".cache" / "fleet-certification.json"

    with pytest.raises(RotationError, match="Certification gate blocked"):
        rotate_repositories(
            RotateOptions(
                manifest_path=manifest_path,
                repo_paths=(repo_dir,),
                apply=True,
                cache_path=cache_path,
            )
        )

    _write_cert(cache_path, manifest_path, status="FAILED")
    with pytest.raises(RotationError, match="failed certification"):
        rotate_repositories(
            RotateOptions(
                manifest_path=manifest_path,
                repo_paths=(repo_dir,),
                apply=True,
                cache_path=cache_path,
            )
        )


def test_dry_run_and_certified_apply_end_to_end(tmp_path: Path) -> None:
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_test_manifest(manifest_path)
    repo_dir = tmp_path / "consumer"
    _seed_target_repo(repo_dir)
    cache_path = tmp_path / ".agents" / ".cache" / "fleet-certification.json"

    # Virgin dry-run without cert cache works read-only against manifest digests
    uncert_dry = rotate_repositories(
        RotateOptions(
            manifest_path=manifest_path,
            repo_paths=(repo_dir,),
            apply=False,
            cache_path=cache_path,
        )
    )
    assert uncert_dry.mode == "dry-run"
    assert uncert_dry.certified is False
    assert uncert_dry.files_changed == 0

    _write_cert(cache_path, manifest_path, status="PASSED")
    dry_summary = rotate_repositories(
        RotateOptions(
            manifest_path=manifest_path,
            repo_paths=(repo_dir,),
            apply=False,
            cache_path=cache_path,
        )
    )
    assert dry_summary.certified is True
    assert dry_summary.manifest_updated is False
    assert dry_summary.files_changed == 2
    assert dry_summary.total_replacements == 4
    assert OLD_BASH in (repo_dir / "docker-compose.qa.yml").read_text(encoding="utf-8")

    apply_summary = rotate_repositories(
        RotateOptions(
            manifest_path=manifest_path,
            repo_paths=(repo_dir,),
            apply=True,
            cache_path=cache_path,
        )
    )
    assert apply_summary.mode == "apply"
    assert apply_summary.manifest_updated is True
    assert apply_summary.files_changed == 2
    assert apply_summary.to_dict()["total_replacements"] == 4

    compose_after = (repo_dir / "docker-compose.qa.yml").read_text(encoding="utf-8")
    assert f"sinfallas/base-bash-qa@{NEW_BASH}" in compose_after
    assert f"sinfallas/base-dotnet:11@{NEW_DOTNET11}" in compose_after
    assert f"sinfallas/base-dotnet:10@{OLD_DOTNET10}" in compose_after

    script_after = (repo_dir / "run.sh").read_text(encoding="utf-8")
    assert "@sha256:11111111..." in script_after
    assert stat.S_IMODE((repo_dir / "run.sh").stat().st_mode) == 0o755

    # Skipped paths, symlinks, and outside files must remain untouched
    assert OLD_BASH in (repo_dir / "CHANGELOG.md").read_text(encoding="utf-8")
    assert OLD_BASH in (repo_dir / "graphify-out" / "graph.json").read_text(encoding="utf-8")
    assert OLD_BASH in (tmp_path / "outside_secret.txt").read_text(encoding="utf-8")

    updated_manifest = load_manifest(manifest_path).by_id()
    assert updated_manifest["bash-qa"].digest == NEW_BASH
    assert updated_manifest["bash-qa"].short_prefix_patterns == ("@sha256:11111111...",)
    assert updated_manifest["dotnet-11"].digest == NEW_DOTNET11
    assert updated_manifest["dotnet-10"].digest == OLD_DOTNET10


def test_rotator_edge_errors_and_skip_globs(tmp_path: Path) -> None:
    manifest_path = tmp_path / "fleet-manifest.json"
    _write_test_manifest(manifest_path)

    assert is_path_skipped("graphify-out/sub/graph.json", ("graphify-out/**",)) is True
    assert is_path_skipped("src/app.py", ("CHANGELOG.md", "graphify-out/**")) is False

    with pytest.raises(RotationError, match="At least one --repo"):
        rotate_repositories(RotateOptions(manifest_path=manifest_path, repo_paths=()))

    with pytest.raises(RotationError, match="not a directory"):
        rotate_repositories(
            RotateOptions(manifest_path=manifest_path, repo_paths=(tmp_path / "nope",))
        )
