# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.contracts (planner, Trivy parser, certification cache)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fleet_sync.contracts import (
    ContractError,
    RawContractOutcome,
    build_contract_plan,
    emit_contract_plan_dir,
    evaluate_contract_outcome,
    load_and_verify_certification,
    load_raw_outcomes_from_dir,
    parse_trivy_report,
    write_certification_report,
)
from fleet_sync.manifest import FleetManifest, ImageSpec, TrivyGate
from fleet_sync.oci_client import CheckStatus, ImageCheckResult

DIGEST_OLD = "sha256:" + "a" * 64
DIGEST_NEW = "sha256:" + "b" * 64
MANIFEST_SHA = "sha256:" + "c" * 64


def _manifest() -> FleetManifest:
    return FleetManifest(
        schema_version="1.0",
        images=(
            ImageSpec(
                id="py-uv",
                repo="sinfallas/base-python-uv",
                tag="3.15",
                digest=DIGEST_OLD,
                required_platforms=("linux/amd64", "linux/arm64"),
                require_non_root=True,
                trivy_gate=TrivyGate(max_high=0, max_critical=0),
                runtime_probes=("python3 --version", "uv --version"),
            ),
            ImageSpec(
                id="alpine",
                repo="alpine",
                tag="3.21",
                digest=DIGEST_OLD,
                required_platforms=("linux/amd64",),
                require_non_root=False,
                trivy_gate=TrivyGate(max_high=0, max_critical=0),
                runtime_probes=(),
            ),
        ),
        skip_paths=(),
    )


def _clean_trivy_json() -> str:
    return json.dumps({"SchemaVersion": 2, "Results": [{"Target": "img", "Vulnerabilities": []}]})


def test_build_contract_plan_modes_and_slot_io(tmp_path: Path) -> None:
    manifest = _manifest()
    checks = [
        ImageCheckResult(
            id="py-uv",
            repo="sinfallas/base-python-uv",
            tag="3.15",
            pinned_digest=DIGEST_OLD,
            live_digest=DIGEST_NEW,
            status=CheckStatus.DRIFT_STALE,
            pinned_exists=True,
            available_platforms=("linux/amd64", "linux/arm64"),
            missing_platforms=(),
        ),
        ImageCheckResult(
            id="alpine",
            repo="alpine",
            tag="3.21",
            pinned_digest=DIGEST_OLD,
            live_digest=DIGEST_OLD,
            status=CheckStatus.OK,
            pinned_exists=True,
            available_platforms=("linux/amd64",),
            missing_platforms=(),
        ),
    ]
    drift_plan = build_contract_plan(manifest, check_results=checks)
    assert [item.id for item in drift_plan] == ["py-uv"]
    assert drift_plan[0].candidate_digest == DIGEST_NEW
    assert drift_plan[0].to_dict()["image_ref"] == f"sinfallas/base-python-uv@{DIGEST_NEW}"

    all_plan = build_contract_plan(manifest, select_all=True)
    assert len(all_plan) == 2

    only_plan = build_contract_plan(manifest, only_ids=("alpine",))
    assert [item.id for item in only_plan] == ["alpine"]

    with pytest.raises(ContractError, match="Unknown image id"):
        build_contract_plan(manifest, only_ids=("nonexistent",))

    jobs_dir = tmp_path / "jobs"
    emit_contract_plan_dir(drift_plan, jobs_dir)
    slot = jobs_dir / "000"
    (slot / "non_root_ok").write_text("1\n", encoding="utf-8")
    (slot / "probes_passed").write_text("2\n", encoding="utf-8")
    (slot / "probes_total").write_text("2\n", encoding="utf-8")
    (slot / "trivy_rc").write_text("0\n", encoding="utf-8")
    (slot / "trivy.json").write_text(_clean_trivy_json(), encoding="utf-8")
    outcomes = load_raw_outcomes_from_dir(jobs_dir)
    assert len(outcomes) == 1
    assert outcomes[0].id == "py-uv"
    assert outcomes[0].non_root_ok is True

    with pytest.raises(ContractError, match="Results index not found"):
        load_raw_outcomes_from_dir(tmp_path / "empty")


def test_parse_trivy_report_nominal_and_degraded() -> None:
    gate = TrivyGate(max_high=0, max_critical=0)
    ok = parse_trivy_report(_clean_trivy_json(), gate)
    assert ok.passed is True
    assert ok.high_count == 0

    no_results = parse_trivy_report(json.dumps({"SchemaVersion": 2, "Results": None}), gate)
    assert no_results.passed is True

    vuln_json = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [
                {
                    "Target": "os",
                    "Vulnerabilities": [
                        {"Severity": "HIGH"},
                        {"Severity": "CRITICAL"},
                        {"Severity": "LOW"},
                    ],
                }
            ],
        }
    )
    failed = parse_trivy_report(vuln_json, gate)
    assert failed.passed is False
    assert failed.high_count == 1
    assert failed.critical_count == 1

    for bad_raw in (
        "",
        "{corrupt",
        "[]",
        json.dumps({"Results": []}),
        json.dumps({"SchemaVersion": 2, "Results": "bad"}),
        json.dumps({"SchemaVersion": 2, "Results": ["bad"]}),
        json.dumps({"SchemaVersion": 2, "Results": [{"Vulnerabilities": "bad"}]}),
    ):
        res = parse_trivy_report(bad_raw, gate)
        assert res.passed is False


def test_evaluate_contract_outcome_pass_and_fail_modes() -> None:
    spec = _manifest().images[0]
    ok_cert = evaluate_contract_outcome(
        spec,
        RawContractOutcome(
            id="py-uv",
            candidate_digest=DIGEST_NEW,
            non_root_ok=True,
            probes_passed=2,
            probes_total=2,
            trivy_json_raw=_clean_trivy_json(),
            trivy_exit_code=0,
        ),
    )
    assert ok_cert.status == "PASSED"
    assert ok_cert.error == ""

    fail_cert = evaluate_contract_outcome(
        spec,
        RawContractOutcome(
            id="py-uv",
            candidate_digest=DIGEST_NEW,
            non_root_ok=False,
            probes_passed=1,
            probes_total=2,
            trivy_json_raw=_clean_trivy_json(),
            trivy_exit_code=1,
            error="pull failed",
        ),
    )
    assert fail_cert.status == "FAILED"
    assert "pull failed" in fail_cert.error
    assert "Non-root" in fail_cert.error
    assert "probes incomplete" in fail_cert.error


def test_certification_cache_write_verify_and_tamper_detection(tmp_path: Path) -> None:
    cache_path = tmp_path / ".agents" / ".cache" / "fleet-certification.json"
    spec = _manifest().images[0]
    cert = evaluate_contract_outcome(
        spec,
        RawContractOutcome(
            id="py-uv",
            candidate_digest=DIGEST_NEW,
            non_root_ok=True,
            probes_passed=2,
            probes_total=2,
            trivy_json_raw=_clean_trivy_json(),
            trivy_exit_code=0,
        ),
    )
    now = datetime(2026, 12, 13, 12, 0, 0, tzinfo=UTC)
    report = write_certification_report(cache_path, MANIFEST_SHA, [cert], certified_at=now)
    assert (cache_path.stat().st_mode & 0o777) == 0o600

    verified = load_and_verify_certification(
        cache_path, expected_manifest_sha256=MANIFEST_SHA, now=now
    )
    assert verified.summary_sha256 == report.summary_sha256
    assert verified.results["py-uv"].status == "PASSED"

    with pytest.raises(ContractError, match="expired"):
        load_and_verify_certification(cache_path, now=now + timedelta(days=2))

    with pytest.raises(ContractError, match="manifest_sha256"):
        load_and_verify_certification(cache_path, expected_manifest_sha256=DIGEST_OLD, now=now)

    tampered = json.loads(cache_path.read_text(encoding="utf-8"))
    tampered["results"]["py-uv"]["digest"] = DIGEST_OLD
    cache_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ContractError, match="summary_sha256 integrity mismatch"):
        load_and_verify_certification(cache_path, now=now)

    tampered["schema_version"] = "9.9"
    cache_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ContractError, match="Unsupported"):
        load_and_verify_certification(cache_path, now=now)

    cache_path.write_text('{"a": 1, "a": 2}', encoding="utf-8")
    with pytest.raises(ContractError, match="Duplicate JSON key"):
        load_and_verify_certification(cache_path, now=now)

    with pytest.raises(ContractError, match="not found"):
        load_and_verify_certification(tmp_path / "missing.json", now=now)
