# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.cli subcommands and exit codes."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from fleet_sync.cli import main
from fleet_sync.manifest import FleetManifest, ImageSpec, TrivyGate, save_manifest_atomic
from fleet_sync.oci_client import CheckStatus, ImageCheckResult

DIGEST_OLD = "sha256:" + "1" * 64
DIGEST_NEW = "sha256:" + "2" * 64


def _setup_manifest(tmp_path: Path) -> Path:
    manifest_path = tmp_path / "fleet-manifest.json"
    manifest = FleetManifest(
        schema_version="1.0",
        images=(
            ImageSpec(
                id="py-uv",
                repo="sinfallas/base-python-uv",
                tag="3.15",
                digest=DIGEST_OLD,
                required_platforms=("linux/amd64",),
                require_non_root=True,
                trivy_gate=TrivyGate(),
                runtime_probes=("python3 --version",),
            ),
        ),
        skip_paths=("CHANGELOG.md",),
    )
    save_manifest_atomic(manifest, manifest_path)
    return manifest_path


def test_cli_version(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "1.1.0" in capsys.readouterr().out


def test_cli_check_table_json_and_output(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path = _setup_manifest(tmp_path)
    fake_res = ImageCheckResult(
        id="py-uv",
        repo="sinfallas/base-python-uv",
        tag="3.15",
        pinned_digest=DIGEST_OLD,
        live_digest=DIGEST_NEW,
        status=CheckStatus.DRIFT_STALE,
        pinned_exists=True,
        available_platforms=("linux/amd64",),
        missing_platforms=(),
        detail="drifted",
    )
    monkeypatch.setattr(
        "fleet_sync.cli.OciRegistryClient.check_manifest",
        lambda _self, _m, max_workers=8: [fake_res],
    )

    rc_table = main(["check", "--manifest", str(manifest_path)])
    assert rc_table == 10
    assert "DRIFT_STALE" in capsys.readouterr().out

    out_report = tmp_path / "check.json"
    rc_json = main(
        [
            "check",
            "--manifest",
            str(manifest_path),
            "--group",
            "qa-11x",
            "--json",
            "--output",
            str(out_report),
        ]
    )
    assert rc_json == 10
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["group"] == "qa-11x"
    assert parsed["summary"]["drift_stale"] == 1
    assert out_report.is_file()


def test_cli_plan_record_rotate_and_export_lock_flow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path = _setup_manifest(tmp_path)
    check_report = tmp_path / "check.json"
    check_report.write_text(
        json.dumps(
            {
                "results": [
                    {
                        "id": "py-uv",
                        "repo": "sinfallas/base-python-uv",
                        "tag": "3.15",
                        "pinned_digest": DIGEST_OLD,
                        "live_digest": DIGEST_NEW,
                        "status": "DRIFT_STALE",
                        "pinned_exists": True,
                        "available_platforms": ["linux/amd64"],
                        "missing_platforms": [],
                        "detail": "moved",
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    jobs_dir = tmp_path / "jobs"
    rc_plan = main(
        [
            "plan-contracts",
            "--manifest",
            str(manifest_path),
            "--check-report",
            str(check_report),
            "--emit-dir",
            str(jobs_dir),
        ]
    )
    assert rc_plan == 0
    plan_data = json.loads(capsys.readouterr().out)
    assert plan_data["count"] == 1

    # Record via JSON file (fail case)
    raw_results = tmp_path / "raw.json"
    raw_results.write_text(
        json.dumps(
            [
                {
                    "id": "py-uv",
                    "candidate_digest": DIGEST_NEW,
                    "non_root_ok": True,
                    "probes_passed": 0,
                    "probes_total": 1,
                    "trivy_json_raw": json.dumps({"SchemaVersion": 2, "Results": []}),
                    "trivy_exit_code": 0,
                }
            ]
        ),
        encoding="utf-8",
    )
    cache_path = tmp_path / ".agents" / ".cache" / "fleet-certification.json"
    rc_fail = main(
        [
            "record-certification",
            "--manifest",
            str(manifest_path),
            "--results",
            str(raw_results),
            "--cache-file",
            str(cache_path),
        ]
    )
    assert rc_fail == 1
    assert json.loads(capsys.readouterr().out)["failed"] == 1

    # Record via results-dir (pass case)
    slot = jobs_dir / "000"
    (slot / "non_root_ok").write_text("1\n", encoding="utf-8")
    (slot / "probes_passed").write_text("1\n", encoding="utf-8")
    (slot / "probes_total").write_text("1\n", encoding="utf-8")
    (slot / "trivy_rc").write_text("0\n", encoding="utf-8")
    (slot / "trivy.json").write_text(
        json.dumps({"SchemaVersion": 2, "Results": []}), encoding="utf-8"
    )
    rc_pass = main(
        [
            "record-certification",
            "--manifest",
            str(manifest_path),
            "--results-dir",
            str(jobs_dir),
            "--cache-file",
            str(cache_path),
        ]
    )
    assert rc_pass == 0
    assert json.loads(capsys.readouterr().out)["passed"] == 1

    # Rotate dry-run and apply
    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "compose.yml").write_text(
        f"image: sinfallas/base-python-uv:3.15@{DIGEST_OLD}\n", encoding="utf-8"
    )

    rc_dry = main(
        [
            "rotate",
            "--dry-run",
            "--manifest",
            str(manifest_path),
            "--repo",
            str(repo_dir),
            "--cache-file",
            str(cache_path),
        ]
    )
    assert rc_dry == 0
    assert "[dry-run]" in capsys.readouterr().out

    rc_apply = main(
        [
            "rotate",
            "--apply",
            "--json",
            "--manifest",
            str(manifest_path),
            "--repo",
            str(repo_dir),
            "--cache-file",
            str(cache_path),
        ]
    )
    assert rc_apply == 0
    assert json.loads(capsys.readouterr().out)["manifest_updated"] is True

    # Export lockfile (human and JSON)
    lock_path = tmp_path / "dist" / "fleet.lock.json"
    assert main(["export-lock", "--manifest", str(manifest_path), "--output", str(lock_path)]) == 0
    assert "Exported" in capsys.readouterr().out
    assert (
        main(
            [
                "--json",
                "export-lock",
                "--group",
                "qa-11x",
                "--manifest",
                str(manifest_path),
                "--cert-cache",
                str(cache_path),
                "--output",
                str(lock_path),
            ]
        )
        == 0
    )
    export_meta = json.loads(capsys.readouterr().out)
    assert export_meta["image_count"] == 1
    assert export_meta["certified_at"] is not None
    lock_payload = json.loads(lock_path.read_text(encoding="utf-8"))
    assert lock_payload["schema_version"] == "1.0"
    assert lock_payload["images"][0]["certified"] is True


def test_req_004_cli_uses_xdg_cache_default_and_external_manifest(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-001/REQ-004: CLI defaults to XDG cache and supports external --manifest."""
    ext_dir = tmp_path / "external"
    ext_dir.mkdir()
    manifest_path = _setup_manifest(ext_dir)
    xdg_dir = tmp_path / "xdg-cache"
    monkeypatch.delenv("FLEET_SYNC_CACHE_DIR", raising=False)
    monkeypatch.setenv("XDG_CACHE_HOME", str(xdg_dir))

    raw_results = tmp_path / "pass.json"
    raw_results.write_text(
        json.dumps(
            [
                {
                    "id": "py-uv",
                    "candidate_digest": DIGEST_NEW,
                    "non_root_ok": True,
                    "probes_passed": 1,
                    "probes_total": 1,
                    "trivy_json_raw": json.dumps({"SchemaVersion": 2, "Results": []}),
                    "trivy_exit_code": 0,
                }
            ]
        ),
        encoding="utf-8",
    )
    rc_rec = main(
        ["record-certification", "--manifest", str(manifest_path), "--results", str(raw_results)]
    )
    assert rc_rec == 0
    capsys.readouterr()

    expected_cache = xdg_dir / "qa-11x-fleet-sync" / "fleet-certification.json"
    assert expected_cache.is_file()

    repo_dir = tmp_path / "consumer"
    repo_dir.mkdir()
    (repo_dir / "compose.yml").write_text(
        f"image: sinfallas/base-python-uv:3.15@{DIGEST_OLD}\n", encoding="utf-8"
    )
    rc_rot = main(["rotate", "--apply", "--manifest", str(manifest_path), "--repo", str(repo_dir)])
    assert rc_rot == 0
    capsys.readouterr()

    lock_path = tmp_path / "fleet.lock.json"
    rc_lock = main(
        ["export-lock", "--json", "--manifest", str(manifest_path), "--output", str(lock_path)]
    )
    assert rc_lock == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["certified_at"] is not None
    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    assert lock_data["images"][0]["certified"] is True


@pytest.mark.parametrize(
    "argv",
    [
        ["check", "--manifest", "/nonexistent/manifest.json"],
        ["record-certification", "--manifest", "{manifest}"],
    ],
)
def test_cli_error_returns_exit_1(
    tmp_path: Path, argv: list[str], capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path = _setup_manifest(tmp_path)
    resolved = [a.replace("{manifest}", str(manifest_path)) for a in argv]
    assert main(resolved) == 1
    assert "ERROR:" in capsys.readouterr().err


def test_cli_record_rejects_bad_payload_and_unknown_id(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    manifest_path = _setup_manifest(tmp_path)
    bad_file = tmp_path / "bad.json"
    bad_file.write_text('{"not": "list"}', encoding="utf-8")
    assert (
        main(["record-certification", "--manifest", str(manifest_path), "--results", str(bad_file)])
        == 1
    )
    assert "JSON array" in capsys.readouterr().err

    unk_file = tmp_path / "unk.json"
    unk_file.write_text(
        json.dumps([{"id": "unknown", "candidate_digest": DIGEST_OLD}]), encoding="utf-8"
    )
    assert (
        main(["record-certification", "--manifest", str(manifest_path), "--results", str(unk_file)])
        == 1
    )
    assert "Unknown image id" in capsys.readouterr().err

    bad_check: Any = tmp_path / "bad_check.json"
    bad_check.write_text('{"results": "nope"}', encoding="utf-8")
    assert (
        main(["plan-contracts", "--manifest", str(manifest_path), "--check-report", str(bad_check)])
        == 1
    )
    assert "Invalid check report" in capsys.readouterr().err


def test_mandate5_compact_bounded_ansi_free_cli_json(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """QA-AI-TOKEN-ECON-01: compact ANSI-free JSON, bounded lists, --full, and JSON errors."""
    from fleet_sync.cli import _emit_json

    _emit_json({"msg": "\x1b[32mOK\x1b[0m", "items": ["\x1b[31mX\x1b[0m"], "n": 1})
    raw_ok = capsys.readouterr().out.strip()
    assert "\n" not in raw_ok and "\x1b[" not in raw_ok
    assert raw_ok == '{"msg":"OK","items":["X"],"n":1}'

    massive = {"valid": False, "errors": [f"e-{i:03d}" for i in range(30)]}
    _emit_json(massive, limit=10, full=False)
    raw_fail = capsys.readouterr().out.strip()
    assert "\n" not in raw_fail and len(raw_fail.encode("utf-8")) <= 8192
    fail_doc = json.loads(raw_fail)
    assert fail_doc["truncated"] is True and fail_doc["remaining"] == 20
    assert len(fail_doc["errors"]) == 10

    _emit_json(massive, limit=10, full=True)
    full_doc = json.loads(capsys.readouterr().out.strip())
    assert "truncated" not in full_doc and len(full_doc["errors"]) == 30

    rc_err = main(["plan-contracts", "--manifest", str(tmp_path / "missing.json"), "--json"])
    assert rc_err == 1
    err_raw = capsys.readouterr().out.strip()
    assert "\n" not in err_raw and json.loads(err_raw)["status"] == "ERROR"


def test_cli_export_lock_ops_11x_group(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """C-01/H-04: CLI accepts --group ops-11x and exports all 8 ops-11x images deterministically."""
    out_lock = tmp_path / "ops-fleet.lock.json"
    rc = main(
        [
            "--json",
            "export-lock",
            "--group",
            "ops-11x",
            "--manifest",
            "fleet-manifest.json",
            "--cache-file",
            str(tmp_path / "no-cache.json"),
            "--output",
            str(out_lock),
        ]
    )
    assert rc == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["image_count"] == 8
    lock_doc = json.loads(out_lock.read_text(encoding="utf-8"))
    assert [img["id"] for img in lock_doc["images"]] == [
        "base-ops-11x",
        "beszel-0.10.2",
        "bifrost",
        "crowdsec-1.6.8",
        "glitchtip-4.2.5",
        "ollama-0.6.5",
        "victoria-logs-1.19.0",
        "victoria-metrics-1.114.0",
    ]
    assert {img["group"] for img in lock_doc["images"]} == {"ops-11x"}


def test_cli_export_lock_full_catalog_45_images(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """H-04: full fleet-manifest.json export emits all 45 catalog images."""
    out_lock = tmp_path / "full-fleet.lock.json"
    rc = main(
        [
            "--json",
            "export-lock",
            "--manifest",
            "fleet-manifest.json",
            "--cache-file",
            str(tmp_path / "no-cache.json"),
            "--output",
            str(out_lock),
        ]
    )
    assert rc == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["image_count"] == 45
    lock_doc = json.loads(out_lock.read_text(encoding="utf-8"))
    assert len(lock_doc["images"]) == 45
