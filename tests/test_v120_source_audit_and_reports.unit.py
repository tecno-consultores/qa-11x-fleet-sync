# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for v1.2.0 audit-sources, --include-matrix, --strict & --report-md."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from fleet_sync.cli import main as cli_main
from fleet_sync.contracts import ImageCertification, write_certification_report
from fleet_sync.manifest import compute_manifest_sha256, load_manifest
from fleet_sync.reporting import render_rotation_markdown, write_rotation_report_md
from fleet_sync.rotator import FileChange, RotationError, RotationSummary
from fleet_sync.source_audit import SourceAuditError, audit_docker_qa_sources

DIGEST_OLD = "sha256:" + "1" * 64
DIGEST_NEW = "sha256:" + "2" * 64


def _write_mini_manifest(path: Path, source_dir: str | None = "base-python-uv") -> Path:
    doc = {
        "schema_version": "1.0",
        "images": [
            {
                "id": "python-uv-3.15",
                "group": "qa-11x",
                "source_dir": source_dir,
                "repo": "sinfallas/base-python-uv",
                "tag": "3.15",
                "digest": DIGEST_OLD,
                "required_platforms": ["linux/amd64", "linux/arm64"],
                "require_non_root": True,
                "trivy_gate": {"max_high": 0, "max_critical": 0},
                "runtime_probes": ["python3 --version"],
            }
        ],
    }
    path.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    return path


def test_audit_sources_nominal_with_matrix_and_cli_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-002: audit-sources validates dirs, buildqa.sh, and --include-matrix LTS axes."""
    mf = _write_mini_manifest(tmp_path / "fleet-manifest.json")
    dqa = tmp_path / "docker-qa"
    (dqa / "base-python-uv").mkdir(parents=True)
    (dqa / "base-python-uv" / "docker-bake.hcl").write_text(
        'target "python-matrix" {\n'
        "  matrix = {\n"
        '    python_version = ["3.11", "3.12", "3.13", "3.14"]\n'
        '    platforms = ["linux/amd64", "linux/arm64"]\n'
        "  }\n"
        "}\n",
        encoding="utf-8",
    )
    (dqa / "buildqa.sh").write_text(
        "docker buildx bake -f base-python-uv/docker-bake.hcl\n", encoding="utf-8"
    )
    (dqa / ".hidden").mkdir()
    (dqa / "notes-only").mkdir()

    rc = cli_main(
        [
            "audit-sources",
            "--manifest",
            str(mf),
            "--docker-qa-dir",
            str(dqa),
            "--include-matrix",
            "--json",
        ]
    )
    assert rc == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["ok"] is True
    assert payload["checked_images"] == 1
    assert payload["missing_source_dirs"] == []
    assert payload["orphan_source_dirs"] == []
    assert payload["broken_buildqa_refs"] == []
    assert payload["matrix_targets"] == [
        {
            "source_dir": "base-python-uv",
            "target": "python-matrix",
            "axis": "python_version",
            "values": ["3.11", "3.12", "3.13", "3.14"],
        }
    ]

    # Text output without --include-matrix
    rc_txt = cli_main(["audit-sources", "--manifest", str(mf), "--docker-qa-dir", str(dqa)])
    assert rc_txt == 0
    assert "[audit-sources] OK" in capsys.readouterr().out


def test_audit_sources_detects_missing_orphan_broken_and_symlinks(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-002: detect missing source_dir, orphan build dir, broken buildqa.sh & SEC-PATH-01."""
    mf = _write_mini_manifest(tmp_path / "fleet-manifest.json", source_dir="missing-dir")
    dqa = tmp_path / "docker-qa"
    (dqa / "orphan-img").mkdir(parents=True)
    (dqa / "orphan-img" / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    (dqa / "buildqa.sh").write_text(
        "docker buildx bake -f ghost-dir/docker-bake.hcl\n", encoding="utf-8"
    )

    rc = cli_main(["audit-sources", "--manifest", str(mf), "--docker-qa-dir", str(dqa), "--json"])
    assert rc == 1
    data = json.loads(capsys.readouterr().out)
    assert data["ok"] is False
    assert data["missing_source_dirs"] == ["missing-dir"]
    assert data["orphan_source_dirs"] == ["orphan-img"]
    assert data["broken_buildqa_refs"] == ["ghost-dir/docker-bake.hcl"]

    # Non-existent docker-qa-dir fails closed
    rc_missing = cli_main(
        ["audit-sources", "--manifest", str(mf), "--docker-qa-dir", str(tmp_path / "nope")]
    )
    assert rc_missing == 1
    assert "ERROR:" in capsys.readouterr().err

    # Symlink docker-qa-dir and symlink buildqa.sh fail closed (SEC-PATH-01)
    sym_dqa = tmp_path / "sym-dqa"
    sym_dqa.symlink_to(dqa)
    with pytest.raises(SourceAuditError):
        audit_docker_qa_sources(load_manifest(mf), sym_dqa)

    dqa2 = tmp_path / "docker-qa-sym"
    dqa2.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    (dqa2 / "base-python-uv").symlink_to(outside)
    mf2 = _write_mini_manifest(tmp_path / "mf2.json", source_dir="base-python-uv")
    with pytest.raises(SourceAuditError):
        audit_docker_qa_sources(load_manifest(mf2), dqa2)

    dqa3 = tmp_path / "docker-qa-sym-script"
    (dqa3 / "base-python-uv").mkdir(parents=True)
    (dqa3 / "base-python-uv" / "docker-bake.hcl").write_text(
        'target "plain" {}\n', encoding="utf-8"
    )
    ext_sh = tmp_path / "ext.sh"
    ext_sh.write_text("#!/bin/sh\n", encoding="utf-8")
    (dqa3 / "buildqa.sh").symlink_to(ext_sh)
    with pytest.raises(SourceAuditError):
        audit_docker_qa_sources(load_manifest(mf2), dqa3, include_matrix=True)

    # Invalid source_dir name with slash fails closed at both manifest and source_audit layers
    from dataclasses import replace

    valid_mf = load_manifest(mf2)
    tampered_mf = replace(valid_mf, images=(replace(valid_mf.images[0], source_dir="../escape"),))
    with pytest.raises(SourceAuditError):
        audit_docker_qa_sources(tampered_mf, dqa)


def test_rotate_strict_exit_10_and_report_md_atomic_sec_path(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-003: rotate --dry-run --strict returns 10 on drift; --report-md writes atomically."""
    mf = _write_mini_manifest(tmp_path / "fleet-manifest.json")
    cert_cache = tmp_path / "cert-cache.json"
    write_certification_report(
        cache_path=cert_cache,
        manifest_sha256=compute_manifest_sha256(mf),
        certifications=[
            ImageCertification(
                id="python-uv-3.15",
                repo="sinfallas/base-python-uv",
                tag="3.15",
                digest=DIGEST_NEW,
                status="PASSED",
                non_root_ok=True,
                probes_passed=1,
                probes_total=1,
                trivy_high=0,
                trivy_critical=0,
                trivy_ok=True,
            )
        ],
    )
    repo = tmp_path / "consumer-repo"
    repo.mkdir()
    (repo / "Makefile").write_text(
        f"PY_IMG := sinfallas/base-python-uv:3.15@{DIGEST_OLD}\n", encoding="utf-8"
    )

    report_file = tmp_path / "out" / "rotation-report.md"
    rc = cli_main(
        [
            "rotate",
            "--dry-run",
            "--strict",
            "--report-md",
            str(report_file),
            "--manifest",
            str(mf),
            "--cache-file",
            str(cert_cache),
            "--repo",
            str(repo),
            "--json",
        ]
    )
    assert rc == 10
    data = json.loads(capsys.readouterr().out)
    assert data["total_replacements"] == 1
    assert report_file.is_file()
    md = report_file.read_text(encoding="utf-8")
    assert "# QA-11X Fleet Rotation Report (`dry-run`)" in md
    assert "`Makefile`" in md

    # Empty summary markdown rendering & secret redaction
    empty_sum = RotationSummary(
        mode="dry-run",
        certified=True,
        manifest_updated=False,
        files_scanned=1,
        files_changed=0,
        total_replacements=0,
        changes=(),
    )
    assert "No pending or applied digest replacements" in render_rotation_markdown(empty_sum)

    secret_sum = RotationSummary(
        mode="dry-run",
        certified=True,
        manifest_updated=False,
        files_scanned=1,
        files_changed=1,
        total_replacements=1,
        changes=(
            FileChange(
                repo_root=str(repo),
                relative_path="a|b.yml",
                replacements=1,
                details=("leak ghp_ABCDEFGHIJKLMNOP1234",),
            ),
        ),
    )
    rendered = render_rotation_markdown(secret_sum)
    assert "ghp_ABCDEFGHIJKLMNOP1234" not in rendered
    assert "a\\|b.yml" in rendered

    # SEC-PATH-01 rejection on traversal, symlink, and out-of-root path
    with pytest.raises(RotationError):
        write_rotation_report_md(empty_sum, Path("../escape.md"))
    sym_report = tmp_path / "sym-report.md"
    sym_report.symlink_to(report_file)
    with pytest.raises(RotationError):
        write_rotation_report_md(empty_sum, sym_report)
    sym_dir = tmp_path / "sym-dir"
    sym_dir.symlink_to(tmp_path / "out")
    with pytest.raises(RotationError):
        write_rotation_report_md(empty_sum, sym_dir / "nested.md")
    with pytest.raises(RotationError):
        write_rotation_report_md(empty_sum, report_file, allowed_root=repo)
    written_in_root = write_rotation_report_md(empty_sum, repo / "ok.md", allowed_root=repo)
    assert written_in_root.is_file()
