# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Certification contract planner, Trivy JSON parser, and outcome evaluator."""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fleet_sync.cert_cache import (
    CERT_SCHEMA_VERSION,
    DEFAULT_CERT_CACHE,
    DEFAULT_CERT_MAX_AGE_SECONDS,
    CertificationReport,
    ContractError,
    ImageCertification,
    compute_results_sha256,
    load_and_verify_certification,
    reanchor_certification_manifest,
    resolve_default_cert_cache,
    write_certification_report,
)
from fleet_sync.manifest import (
    FleetManifest,
    ImageSpec,
    TrivyGate,
    validate_digest,
)
from fleet_sync.oci_client import CheckStatus, ImageCheckResult

__all__ = [
    "CERT_SCHEMA_VERSION",
    "DEFAULT_CERT_CACHE",
    "DEFAULT_CERT_MAX_AGE_SECONDS",
    "CertificationReport",
    "ContractError",
    "ContractPlanItem",
    "ImageCertification",
    "RawContractOutcome",
    "TrivyGateResult",
    "build_contract_plan",
    "compute_results_sha256",
    "emit_contract_plan_dir",
    "evaluate_contract_outcome",
    "load_and_verify_certification",
    "load_raw_outcomes_from_dir",
    "parse_trivy_report",
    "reanchor_certification_manifest",
    "resolve_default_cert_cache",
    "write_certification_report",
]


@dataclass(frozen=True)
class ContractPlanItem:
    """Serialized certification job executed sequentially by the host wrapper."""

    id: str
    repo: str
    tag: str
    current_digest: str
    candidate_digest: str
    image_ref: str
    require_non_root: bool
    trivy_gate: TrivyGate
    runtime_probes: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize plan item to JSON-ready dict."""
        return {
            "id": self.id,
            "repo": self.repo,
            "tag": self.tag,
            "current_digest": self.current_digest,
            "candidate_digest": self.candidate_digest,
            "image_ref": self.image_ref,
            "require_non_root": self.require_non_root,
            "trivy_gate": {
                "max_high": self.trivy_gate.max_high,
                "max_critical": self.trivy_gate.max_critical,
            },
            "runtime_probes": list(self.runtime_probes),
        }


@dataclass(frozen=True)
class TrivyGateResult:
    """Result of evaluating Trivy JSON vulnerability output against TrivyGate."""

    passed: bool
    high_count: int
    critical_count: int
    error: str = ""


@dataclass(frozen=True)
class RawContractOutcome:
    """Raw probe and Trivy output collected by the host shell wrapper."""

    id: str
    candidate_digest: str
    non_root_ok: bool
    probes_passed: int
    probes_total: int
    trivy_json_raw: str
    trivy_exit_code: int = 0
    error: str = ""
    tarball_mode: bool = False


@dataclass(frozen=True)
class _GateFlags:
    non_root_ok: bool
    probes_ok: bool
    trivy_ok: bool


def _resolve_candidate_digest(spec: ImageSpec, check_map: dict[str, ImageCheckResult]) -> str:
    check = check_map.get(spec.id)
    if check is not None and check.live_digest is not None:
        return check.live_digest
    return spec.digest


def _is_drift_candidate(check: ImageCheckResult | None) -> bool:
    if check is None or check.live_digest is None or check.missing_platforms:
        return False
    return check.status in {CheckStatus.DRIFT_STALE, CheckStatus.BROKEN_404}


def _should_select_spec(
    spec: ImageSpec,
    check_map: dict[str, ImageCheckResult],
    select_all: bool,
    only_ids: set[str],
) -> bool:
    if only_ids:
        return spec.id in only_ids
    if select_all:
        return True
    return _is_drift_candidate(check_map.get(spec.id))


def emit_contract_plan_dir(plan: list[ContractPlanItem], target_dir: Path) -> None:
    """Write shell-safe per-candidate job files for host Bash Rule Zero execution."""
    target_dir.mkdir(parents=True, exist_ok=True)
    index_lines: list[str] = []
    for idx, item in enumerate(plan):
        slot = f"{idx:03d}"
        slot_dir = target_dir / slot
        slot_dir.mkdir(parents=True, exist_ok=True)
        (slot_dir / "id").write_text(f"{item.id}\n", encoding="utf-8")
        (slot_dir / "image_ref").write_text(f"{item.image_ref}\n", encoding="utf-8")
        (slot_dir / "digest").write_text(f"{item.candidate_digest}\n", encoding="utf-8")
        (slot_dir / "require_non_root").write_text(
            "1\n" if item.require_non_root else "0\n", encoding="utf-8"
        )
        probes_body = "".join(f"{probe}\n" for probe in item.runtime_probes)
        (slot_dir / "probes.txt").write_text(probes_body, encoding="utf-8")
        index_lines.append(slot)
    (target_dir / "index.txt").write_text(
        "".join(f"{line}\n" for line in index_lines), encoding="utf-8"
    )


def _read_slot_field(slot_dir: Path, name: str, default: str = "") -> str:
    field_path = slot_dir / name
    if not field_path.is_file():
        return default
    return field_path.read_text(encoding="utf-8").strip()


def _load_slot_outcome(slot_dir: Path) -> RawContractOutcome:
    trivy_file = slot_dir / "trivy.json"
    trivy_raw = trivy_file.read_text(encoding="utf-8") if trivy_file.is_file() else ""
    return RawContractOutcome(
        id=_read_slot_field(slot_dir, "id"),
        candidate_digest=_read_slot_field(slot_dir, "digest"),
        non_root_ok=_read_slot_field(slot_dir, "non_root_ok", "0") == "1",
        probes_passed=int(_read_slot_field(slot_dir, "probes_passed", "0")),
        probes_total=int(_read_slot_field(slot_dir, "probes_total", "0")),
        trivy_json_raw=trivy_raw,
        trivy_exit_code=int(_read_slot_field(slot_dir, "trivy_rc", "1")),
        error=_read_slot_field(slot_dir, "error", ""),
        tarball_mode=_read_slot_field(slot_dir, "tarball_mode", "0") == "1",
    )


def load_raw_outcomes_from_dir(results_dir: Path) -> list[RawContractOutcome]:
    """Load per-candidate raw outcomes produced by scripts/fleet-sync.sh."""
    index_file = results_dir / "index.txt"
    if not index_file.is_file():
        raise ContractError(f"Results index not found: {index_file}")
    raw_lines = index_file.read_text(encoding="utf-8").splitlines()
    slots = [s for s in map(str.strip, raw_lines) if s]
    return [_load_slot_outcome(results_dir / slot) for slot in slots]


def _validate_only_ids(known: dict[str, ImageSpec], only_ids: tuple[str, ...]) -> set[str]:
    unknown = sorted(set(only_ids) - set(known))
    if unknown:
        raise ContractError(f"Unknown image id(s) in --only: {', '.join(unknown)}")
    return set(only_ids)


def _build_plan_item(spec: ImageSpec, check_map: dict[str, ImageCheckResult]) -> ContractPlanItem:
    candidate = validate_digest(_resolve_candidate_digest(spec, check_map), f"{spec.id}.candidate")
    return ContractPlanItem(
        id=spec.id,
        repo=spec.repo,
        tag=spec.tag,
        current_digest=spec.digest,
        candidate_digest=candidate,
        image_ref=spec.digest_ref(candidate),
        require_non_root=spec.require_non_root,
        trivy_gate=spec.trivy_gate,
        runtime_probes=spec.runtime_probes,
    )


def _index_check_results(
    check_results: list[ImageCheckResult] | None,
) -> dict[str, ImageCheckResult]:
    if not check_results:
        return {}
    return {item.id: item for item in check_results}


def build_contract_plan(
    manifest: FleetManifest,
    check_results: list[ImageCheckResult] | None = None,
    select_all: bool = False,
    only_ids: tuple[str, ...] = (),
) -> list[ContractPlanItem]:
    """Build deterministic serialized certification plan for candidate images."""
    only_set = _validate_only_ids(manifest.by_id(), only_ids)
    check_map = _index_check_results(check_results)
    plan: list[ContractPlanItem] = []
    for spec in manifest.images:
        if _should_select_spec(spec, check_map, select_all, only_set):
            plan.append(_build_plan_item(spec, check_map))
    return plan


def _severity_label(entry: Any) -> str:
    return str(entry.get("Severity", "")).upper() if isinstance(entry, dict) else ""


def _extract_target_severities(target: Any) -> list[str]:
    if not isinstance(target, dict):
        raise ContractError("Trivy Results entry must be a JSON object")
    vulns = target.get("Vulnerabilities")
    if vulns is None:
        return []
    if not isinstance(vulns, list):
        raise ContractError("Trivy Vulnerabilities field must be a list")
    return list(map(_severity_label, vulns))


def _count_trivy_severities(results: list[Any]) -> tuple[int, int]:
    counts: Counter[str] = Counter()
    for target in results:
        counts.update(_extract_target_severities(target))
    return counts["HIGH"], counts["CRITICAL"]


def _load_trivy_results(raw_json: str) -> list[Any]:
    parsed = json.loads(raw_json)
    if not isinstance(parsed, dict) or "SchemaVersion" not in parsed:
        raise ContractError("Missing SchemaVersion in Trivy JSON payload")
    raw_results = parsed.get("Results")
    if raw_results is None:
        return []
    if not isinstance(raw_results, list):
        raise ContractError("Trivy Results field is not a list")
    return raw_results


def parse_trivy_report(raw_json: str, gate: TrivyGate) -> TrivyGateResult:
    """Parse Trivy JSON output and enforce HIGH/CRITICAL thresholds (fail-closed)."""
    if not raw_json.strip():
        return TrivyGateResult(
            passed=False, high_count=-1, critical_count=-1, error="Empty Trivy JSON output"
        )
    try:
        high_count, critical_count = _count_trivy_severities(_load_trivy_results(raw_json))
    except (json.JSONDecodeError, ContractError) as exc:
        return TrivyGateResult(
            passed=False, high_count=-1, critical_count=-1, error=f"Corrupt Trivy JSON: {exc}"
        )
    passed = high_count <= gate.max_high and critical_count <= gate.max_critical
    detail = "" if passed else f"Trivy gate exceeded (HIGH={high_count}, CRITICAL={critical_count})"
    return TrivyGateResult(
        passed=passed, high_count=high_count, critical_count=critical_count, error=detail
    )


def _collect_outcome_errors(
    flags: _GateFlags,
    outcome: RawContractOutcome,
    trivy_res: TrivyGateResult,
) -> list[str]:
    checks = (
        (bool(outcome.error), outcome.error),
        (not flags.non_root_ok, "Non-root execution check failed"),
        (
            not flags.probes_ok,
            f"Runtime probes incomplete ({outcome.probes_passed}/{outcome.probes_total})",
        ),
        (not flags.trivy_ok, trivy_res.error or f"Trivy exited {outcome.trivy_exit_code}"),
    )
    return [message for failed, message in checks if failed]


def _probes_satisfied(spec: ImageSpec, outcome: RawContractOutcome) -> bool:
    if outcome.tarball_mode and outcome.probes_total == 0:
        return outcome.probes_passed == 0
    return outcome.probes_passed == outcome.probes_total and outcome.probes_total == len(
        spec.runtime_probes
    )


def evaluate_contract_outcome(spec: ImageSpec, outcome: RawContractOutcome) -> ImageCertification:
    """Combine non-root check, runtime probes, and Trivy report into an ImageCertification."""
    digest = validate_digest(outcome.candidate_digest, f"{spec.id}.candidate_digest")
    trivy_res = parse_trivy_report(outcome.trivy_json_raw, spec.trivy_gate)
    flags = _GateFlags(
        non_root_ok=outcome.non_root_ok or not spec.require_non_root,
        probes_ok=_probes_satisfied(spec, outcome),
        trivy_ok=trivy_res.passed and outcome.trivy_exit_code == 0,
    )
    errors = _collect_outcome_errors(flags, outcome, trivy_res)
    status = "PASSED" if not errors else "FAILED"
    return ImageCertification(
        id=spec.id,
        repo=spec.repo,
        tag=spec.tag,
        digest=digest,
        status=status,
        non_root_ok=flags.non_root_ok,
        probes_passed=outcome.probes_passed,
        probes_total=outcome.probes_total,
        trivy_high=max(0, trivy_res.high_count),
        trivy_critical=max(0, trivy_res.critical_count),
        trivy_ok=flags.trivy_ok,
        error="; ".join(errors),
    )
