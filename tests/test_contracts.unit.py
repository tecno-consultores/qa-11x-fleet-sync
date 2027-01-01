# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.contracts (planner, Trivy parser, certification cache)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

from fleet_sync.cert_cache import compute_cert_hmac, resolve_signing_key
from fleet_sync.contracts import (
    ContractError,
    RawContractOutcome,
    build_contract_plan,
    emit_contract_plan_dir,
    evaluate_contract_outcome,
    load_and_verify_certification,
    load_raw_outcomes_from_dir,
    parse_trivy_report,
    reanchor_certification_manifest,
    resolve_default_cert_cache,
    write_certification_report,
)
from fleet_sync.manifest import FleetManifest, ImageSpec, ManifestError, TrivyGate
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


def test_req_001_reanchor_certification_manifest_and_fail_closed(tmp_path: Path) -> None:
    """REQ-001: reanchor_certification_manifest atomically updates manifest_sha256 (0600)."""
    cache_path = tmp_path / "cache" / "fleet-certification.json"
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
    now = datetime(2026, 12, 14, 10, 0, 0, tzinfo=UTC)
    report = write_certification_report(cache_path, MANIFEST_SHA, [cert], certified_at=now)
    new_manifest_sha = "sha256:" + "d" * 64

    reanchored = reanchor_certification_manifest(cache_path, report, new_manifest_sha)
    assert reanchored.manifest_sha256 == new_manifest_sha
    assert reanchored.certified_at == report.certified_at
    assert reanchored.summary_sha256 == report.summary_sha256
    assert (cache_path.stat().st_mode & 0o777) == 0o600

    loaded = load_and_verify_certification(
        cache_path, expected_manifest_sha256=new_manifest_sha, now=now
    )
    assert loaded == reanchored

    with pytest.raises(ManifestError, match="Invalid manifest_sha256"):
        reanchor_certification_manifest(cache_path, report, "sha256:short")

    tampered = type(report)(
        schema_version=report.schema_version,
        certified_at=report.certified_at,
        manifest_sha256=report.manifest_sha256,
        summary_sha256="sha256:" + "0" * 64,
        results=report.results,
    )
    with pytest.raises(ContractError, match="invalid summary_sha256"):
        reanchor_certification_manifest(cache_path, tampered, new_manifest_sha)


def test_req_004_resolve_default_cert_cache_xdg_precedence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-004: FLEET_SYNC_CACHE_DIR > XDG_CACHE_HOME > ~/.cache/qa-11x-fleet-sync."""
    monkeypatch.setenv("FLEET_SYNC_CACHE_DIR", str(tmp_path / "explicit"))
    monkeypatch.setenv("XDG_CACHE_HOME", str(tmp_path / "xdg"))
    assert resolve_default_cert_cache() == tmp_path / "explicit" / "fleet-certification.json"

    monkeypatch.delenv("FLEET_SYNC_CACHE_DIR")
    assert (
        resolve_default_cert_cache()
        == tmp_path / "xdg" / "qa-11x-fleet-sync" / "fleet-certification.json"
    )

    monkeypatch.delenv("XDG_CACHE_HOME")
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    assert (
        resolve_default_cert_cache()
        == tmp_path / "home" / ".cache" / "qa-11x-fleet-sync" / "fleet-certification.json"
    )


def test_cert_cache_validation_edge_cases_and_boundaries(tmp_path: Path) -> None:
    """Cover cert_cache.py L153/L157/L177-178/L199 and timestamp/schema boundaries."""
    cache_path = tmp_path / "cert.json"
    now = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)

    # Exact boundaries: -300s allowed, -301s rejected; 86400s allowed, 86401s rejected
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
    assert ok_cert.to_dict()["trivy_ok"] is True
    assert ok_cert.to_dict()["probes_passed"] == 2
    write_certification_report(cache_path, MANIFEST_SHA, [ok_cert], certified_at=now)
    assert (cache_path.parent.stat().st_mode & 0o777) == 0o700
    early = load_and_verify_certification(cache_path, now=now - timedelta(seconds=300))
    assert early.schema_version == "1.0"
    edge = load_and_verify_certification(cache_path, now=now + timedelta(seconds=86400))
    assert edge.certified_at.endswith("Z")
    with pytest.raises(ContractError, match="out of window"):
        load_and_verify_certification(cache_path, now=now - timedelta(seconds=301))
    with pytest.raises(ContractError, match="out of window"):
        load_and_verify_certification(cache_path, now=now + timedelta(seconds=86401))

    base = json.loads(cache_path.read_text(encoding="utf-8"))

    # Invalid certified_at timestamp
    bad_ts = {**base, "certified_at": "2026-12-14"}
    cache_path.write_text(json.dumps(bad_ts), encoding="utf-8")
    with pytest.raises(ContractError, match="Invalid certified_at"):
        load_and_verify_certification(cache_path, now=now)

    # Non-dict results
    bad_res = {**base, "results": []}
    cache_path.write_text(json.dumps(bad_res), encoding="utf-8")
    with pytest.raises(ContractError, match="must be an object"):
        load_and_verify_certification(cache_path, now=now)

    # Non-dict entry inside results
    bad_entry = {**base, "results": {"py-uv": "not-an-object"}}
    cache_path.write_text(json.dumps(bad_entry), encoding="utf-8")
    with pytest.raises(ContractError, match="must be an object"):
        load_and_verify_certification(cache_path, now=now)

    # Invalid status inside entry
    bad_status = {**base, "results": {"py-uv": {**base["results"]["py-uv"], "status": "PENDING"}}}
    cache_path.write_text(json.dumps(bad_status), encoding="utf-8")
    with pytest.raises(ContractError, match="Invalid certification status"):
        load_and_verify_certification(cache_path, now=now)

    # Non-dict JSON root
    cache_path.write_text("[]", encoding="utf-8")
    with pytest.raises(ContractError, match="Unsupported"):
        load_and_verify_certification(cache_path, now=now)


def test_contracts_plan_trivy_and_outcome_boundaries(tmp_path: Path) -> None:
    """Kill surviving boundary mutants in contracts.py."""
    manifest = _manifest()
    assert build_contract_plan(manifest, check_results=None, select_all=False) == []

    arch_bad = ImageCheckResult(
        id="py-uv",
        repo="sinfallas/base-python-uv",
        tag="3.15",
        pinned_digest=DIGEST_OLD,
        live_digest=DIGEST_NEW,
        status=CheckStatus.BROKEN_404,
        pinned_exists=False,
        available_platforms=("linux/amd64",),
        missing_platforms=("linux/arm64",),
    )
    assert build_contract_plan(manifest, check_results=[arch_bad]) == []

    broken_ok_arch = ImageCheckResult(
        id="py-uv",
        repo="sinfallas/base-python-uv",
        tag="3.15",
        pinned_digest=DIGEST_OLD,
        live_digest=DIGEST_NEW,
        status=CheckStatus.BROKEN_404,
        pinned_exists=False,
        available_platforms=("linux/amd64", "linux/arm64"),
        missing_platforms=(),
    )
    plan = build_contract_plan(manifest, check_results=[broken_ok_arch])
    assert len(plan) == 1
    plan_dict = plan[0].to_dict()
    assert plan_dict["trivy_gate"] == {"max_high": 0, "max_critical": 0}
    assert plan_dict["runtime_probes"] == ["python3 --version", "uv --version"]
    assert plan_dict["require_non_root"] is True

    # Emit non-root=False slot and load without trivy.json
    alpine_plan = build_contract_plan(manifest, only_ids=("alpine",))
    jobs_dir = tmp_path / "jobs-alpine"
    emit_contract_plan_dir(alpine_plan, jobs_dir)
    assert (jobs_dir / "000" / "require_non_root").read_text(encoding="utf-8") == "0\n"
    (jobs_dir / "000" / "error").write_text("pull err\n", encoding="utf-8")
    loaded = load_raw_outcomes_from_dir(jobs_dir)
    assert loaded[0].trivy_json_raw == ""
    assert loaded[0].error == "pull err"
    assert loaded[0].trivy_exit_code == 1

    # Trivy threshold boundary & non-dict vuln entry
    one_high = json.dumps(
        {
            "SchemaVersion": 2,
            "Results": [{"Vulnerabilities": [{"Severity": "high"}, "ignored-entry"]}],
        }
    )
    assert parse_trivy_report(one_high, TrivyGate(max_high=1, max_critical=0)).passed is True
    fail_high = parse_trivy_report(one_high, TrivyGate(max_high=0, max_critical=0))
    assert fail_high.passed is False
    assert "HIGH=1" in fail_high.error
    assert parse_trivy_report("   ", TrivyGate()).error == "Empty Trivy JSON output"

    # Non-root optional image passes with non_root_ok=False; trivy nonzero exit fails cleanly
    alpine_spec = manifest.images[1]
    opt_pass = evaluate_contract_outcome(
        alpine_spec,
        RawContractOutcome(
            id="alpine",
            candidate_digest=DIGEST_NEW,
            non_root_ok=False,
            probes_passed=0,
            probes_total=0,
            trivy_json_raw=_clean_trivy_json(),
            trivy_exit_code=0,
        ),
    )
    assert opt_pass.status == "PASSED"
    assert opt_pass.non_root_ok is True

    rc_fail = evaluate_contract_outcome(
        alpine_spec,
        RawContractOutcome(
            id="alpine",
            candidate_digest=DIGEST_NEW,
            non_root_ok=True,
            probes_passed=0,
            probes_total=0,
            trivy_json_raw=_clean_trivy_json(),
            trivy_exit_code=2,
        ),
    )
    assert rc_fail.status == "FAILED"
    assert "Trivy exited 2" in rc_fail.error


def test_v100_cert_cache_hmac_sealing_and_reanchor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-003: optional FLEET_SIGNING_KEY HMAC-SHA256 sealing and R2 re-anchoring."""
    cache_path = tmp_path / "cert-hmac.json"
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
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    monkeypatch.setenv("FLEET_SIGNING_KEY", "  cert-secret-123  ")
    assert resolve_signing_key() == "cert-secret-123"
    assert resolve_signing_key("   ") is None

    sealed = write_certification_report(cache_path, MANIFEST_SHA, [cert], certified_at=now)
    assert sealed.hmac_sha256 == compute_cert_hmac(sealed, "cert-secret-123")
    loaded = load_and_verify_certification(
        cache_path, expected_manifest_sha256=MANIFEST_SHA, now=now
    )
    assert loaded.hmac_sha256 == sealed.hmac_sha256

    reanchored = reanchor_certification_manifest(cache_path, loaded, DIGEST_NEW)
    assert reanchored.manifest_sha256 == DIGEST_NEW
    assert reanchored.hmac_sha256 == compute_cert_hmac(reanchored, "cert-secret-123")
    assert reanchored.hmac_sha256 != loaded.hmac_sha256

    reloaded = load_and_verify_certification(
        cache_path, expected_manifest_sha256=DIGEST_NEW, now=now
    )
    assert reloaded.hmac_sha256 == reanchored.hmac_sha256


def test_v100_cert_cache_hmac_fail_closed_cases(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """REQ-003: fail-closed cert cache HMAC checks (wrong key, missing key, bad tag, unsigned)."""
    cache_path = tmp_path / "cert-hmac-fail.json"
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
    now = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    monkeypatch.setenv("FLEET_SIGNING_KEY", "key-one")
    sealed = write_certification_report(cache_path, MANIFEST_SHA, [cert], certified_at=now)

    # Wrong key
    monkeypatch.setenv("FLEET_SIGNING_KEY", "key-two")
    with pytest.raises(ContractError, match="hmac_sha256 integrity mismatch"):
        load_and_verify_certification(cache_path, now=now)

    # Missing key for sealed cache (load + reanchor)
    monkeypatch.delenv("FLEET_SIGNING_KEY", raising=False)
    with pytest.raises(ContractError, match="FLEET_SIGNING_KEY is required"):
        load_and_verify_certification(cache_path, now=now)
    with pytest.raises(ContractError, match="FLEET_SIGNING_KEY is required"):
        reanchor_certification_manifest(cache_path, sealed, DIGEST_NEW)

    # Unsigned cache rejected when FLEET_SIGNING_KEY is required
    write_certification_report(cache_path, MANIFEST_SHA, [cert], certified_at=now)
    monkeypatch.setenv("FLEET_SIGNING_KEY", "key-one")
    with pytest.raises(ContractError, match="missing required hmac_sha256"):
        load_and_verify_certification(cache_path, now=now)

    # Malformed hmac_sha256 prefix & hex length
    raw = json.loads(cache_path.read_text(encoding="utf-8"))
    raw["hmac_sha256"] = "bad-prefix"
    cache_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ContractError, match="Invalid certification hmac_sha256 format"):
        load_and_verify_certification(cache_path, now=now)

    raw["hmac_sha256"] = "hmac-sha256:ZZZZ"
    cache_path.write_text(json.dumps(raw), encoding="utf-8")
    with pytest.raises(ContractError, match="Invalid certification hmac_sha256 hex digest"):
        load_and_verify_certification(cache_path, now=now)


def test_offline_tarball_mode_evaluates_trivy_without_runtime_probes(tmp_path: Path) -> None:
    """Offline --image-tarball slots record tarball_mode=1 so Trivy-only certification passes."""
    manifest = _manifest()
    spec = manifest.images[0]
    jobs_dir = tmp_path / "tar-jobs"
    emit_contract_plan_dir(build_contract_plan(manifest, only_ids=("py-uv",)), jobs_dir)
    slot = jobs_dir / "000"
    (slot / "tarball_mode").write_text("1\n", encoding="utf-8")
    (slot / "non_root_ok").write_text("1\n", encoding="utf-8")
    (slot / "probes_passed").write_text("0\n", encoding="utf-8")
    (slot / "probes_total").write_text("0\n", encoding="utf-8")
    (slot / "trivy_rc").write_text("0\n", encoding="utf-8")
    (slot / "trivy.json").write_text(_clean_trivy_json(), encoding="utf-8")
    outcomes = load_raw_outcomes_from_dir(jobs_dir)
    assert outcomes[0].tarball_mode is True
    cert = evaluate_contract_outcome(spec, outcomes[0])
    assert cert.status == "PASSED"
    assert cert.trivy_ok is True
