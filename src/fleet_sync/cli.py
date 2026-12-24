# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Command-line entrypoint for qa-11x-fleet-sync."""

from __future__ import annotations

import argparse
import json
import re
import sys
from collections import Counter
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from fleet_sync import __version__
from fleet_sync.contracts import (
    ContractError,
    ImageCertification,
    RawContractOutcome,
    build_contract_plan,
    emit_contract_plan_dir,
    evaluate_contract_outcome,
    load_raw_outcomes_from_dir,
    resolve_default_cert_cache,
    write_certification_report,
)
from fleet_sync.cosign import (
    sign_lockfile_cosign,
    verify_lockfile_cosign,
    verify_oci_images_cosign,
)
from fleet_sync.lockfile import LockfileExportResult, export_lockfile, verify_lockfile_sidecars
from fleet_sync.manifest import (
    VALID_IMAGE_GROUPS,
    ImageSpec,
    ManifestError,
    compute_manifest_sha256,
    load_manifest,
    load_strict_json,
    write_text_atomic,
)
from fleet_sync.oci_client import (
    CheckStatus,
    ImageCheckResult,
    OciRegistryClient,
    compute_check_exit_code,
)
from fleet_sync.reporting import write_rotation_report_md
from fleet_sync.rotator import RotateOptions, RotationError, rotate_repositories
from fleet_sync.source_audit import SourceAuditError, audit_docker_qa_sources

DEFAULT_MANIFEST = Path("fleet-manifest.json")
DEFAULT_LOCK_OUTPUT = Path("dist/fleet.lock.json")
DEFAULT_JSON_LIMIT = 20
_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")
_BOUNDED_LIST_KEYS = ("results", "errors", "candidates", "changes", "issues", "matrix_targets")


def _strip_ansi_obj(value: Any) -> Any:
    if isinstance(value, str):
        return _ANSI_RE.sub("", value)
    if isinstance(value, dict):
        return dict(zip(value.keys(), map(_strip_ansi_obj, value.values()), strict=True))
    if isinstance(value, (list, tuple)):
        return list(map(_strip_ansi_obj, value))
    return value


def _truncate_list_field(out: dict[str, Any], key: str, limit: int) -> int:
    val = out.get(key)
    if isinstance(val, list) and len(val) > limit:
        out[key] = val[:limit]
        return len(val) - limit
    return 0


def _should_skip_bounding(payload: Any, *, limit: int, full: bool) -> bool:
    return full or limit <= 0 or not isinstance(payload, dict)


def _bound_json_payload(payload: Any, *, limit: int, full: bool) -> Any:
    if _should_skip_bounding(payload, limit=limit, full=full):
        return payload
    out = dict(payload)
    remaining = sum(_truncate_list_field(out, key, limit) for key in _BOUNDED_LIST_KEYS)
    if remaining > 0:
        out["truncated"] = True
        out["remaining"] = remaining
    return out


def _emit_json(
    payload: Any,
    *,
    limit: int = DEFAULT_JSON_LIMIT,
    full: bool = False,
) -> None:
    bounded = _bound_json_payload(payload, limit=limit, full=full)
    cleaned = _strip_ansi_obj(bounded)
    raw = json.dumps(cleaned, separators=(",", ":"), ensure_ascii=False)
    sys.stdout.write(_ANSI_RE.sub("", raw) + "\n")


def _emit_json_args(payload: Any, args: argparse.Namespace) -> None:
    _emit_json(
        payload,
        limit=int(getattr(args, "limit", DEFAULT_JSON_LIMIT)),
        full=bool(getattr(args, "full", False)),
    )


def _format_check_table(results: list[ImageCheckResult]) -> str:
    lines = ["ID                       STATUS         PINNED              LIVE"]
    for item in results:
        pinned_short = item.pinned_digest[:19]
        live_short = item.live_digest[:19] if item.live_digest else "-"
        lines.append(f"{item.id:<24} {str(item.status):<14} {pinned_short:<19} {live_short}")
    return "\n".join(lines) + "\n"


def _summarize_check_results(results: list[ImageCheckResult]) -> dict[str, int]:
    counts = Counter(item.status for item in results)
    return {
        "total": len(results),
        "ok": counts[CheckStatus.OK],
        "drift_stale": counts[CheckStatus.DRIFT_STALE],
        "broken_404": counts[CheckStatus.BROKEN_404],
        "arch_mismatch": counts[CheckStatus.ARCH_MISMATCH],
        "error": counts[CheckStatus.ERROR],
    }


def _handle_check(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest)).filter_group(args.group)
    client = OciRegistryClient(timeout=float(args.timeout))
    results = client.check_manifest(manifest, max_workers=int(args.workers))
    exit_code = compute_check_exit_code(results)
    payload = {
        "schema_version": manifest.schema_version,
        "group": args.group,
        "exit_code": exit_code,
        "summary": _summarize_check_results(results),
        "results": [r.to_dict() for r in results],
    }
    if args.output:
        write_text_atomic(Path(args.output), json.dumps(payload, indent=2) + "\n")
    if args.json:
        _emit_json_args(payload, args)
    else:
        sys.stdout.write(_format_check_table(results))
    return exit_code


def _load_check_results_file(path: Path) -> list[ImageCheckResult]:
    raw = load_strict_json(path.read_text(encoding="utf-8"), source=str(path))
    items = raw.get("results") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        raise ContractError(f"Invalid check report format in {path}")
    return [_parse_check_result_entry(item) for item in items]


def _parse_check_result_entry(item: Any) -> ImageCheckResult:
    if not isinstance(item, dict):
        raise ContractError("Check report entry must be an object")
    return ImageCheckResult(
        id=str(item["id"]),
        repo=str(item["repo"]),
        tag=str(item["tag"]),
        pinned_digest=str(item["pinned_digest"]),
        live_digest=item.get("live_digest"),
        status=CheckStatus(str(item["status"])),
        pinned_exists=item.get("pinned_exists"),
        available_platforms=tuple(item.get("available_platforms", ())),
        missing_platforms=tuple(item.get("missing_platforms", ())),
        detail=str(item.get("detail", "")),
    )


def _handle_plan_contracts(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    manifest = load_manifest(manifest_path).filter_group(args.group)
    check_results = _load_check_results_file(Path(args.check_report)) if args.check_report else None
    plan = build_contract_plan(
        manifest=manifest,
        check_results=check_results,
        select_all=bool(args.all),
        only_ids=tuple(args.only or ()),
    )
    if args.emit_dir:
        emit_contract_plan_dir(plan, Path(args.emit_dir))
    payload = {
        "schema_version": manifest.schema_version,
        "manifest_sha256": compute_manifest_sha256(manifest_path),
        "count": len(plan),
        "candidates": [item.to_dict() for item in plan],
    }
    _emit_json_args(payload, args)
    return 0


def _parse_raw_outcome(entry: Any) -> RawContractOutcome:
    if not isinstance(entry, dict):
        raise ContractError("Raw outcome entry must be a JSON object")
    return RawContractOutcome(
        id=str(entry["id"]),
        candidate_digest=str(entry["candidate_digest"]),
        non_root_ok=bool(entry.get("non_root_ok", False)),
        probes_passed=int(entry.get("probes_passed", 0)),
        probes_total=int(entry.get("probes_total", 0)),
        trivy_json_raw=str(entry.get("trivy_json_raw", "")),
        trivy_exit_code=int(entry.get("trivy_exit_code", 0)),
        error=str(entry.get("error", "")),
    )


def _load_outcomes_for_recording(args: argparse.Namespace) -> list[RawContractOutcome]:
    if args.results_dir:
        return load_raw_outcomes_from_dir(Path(args.results_dir))
    if not args.results:
        raise ContractError("Either --results or --results-dir must be provided")
    raw_path = Path(args.results)
    raw_data = load_strict_json(raw_path.read_text(encoding="utf-8"), source=str(raw_path))
    if not isinstance(raw_data, list):
        raise ContractError("Certification raw results file must be a JSON array")
    return [_parse_raw_outcome(entry) for entry in raw_data]


def _evaluate_all_outcomes(
    specs: dict[str, ImageSpec], outcomes: list[RawContractOutcome]
) -> list[ImageCertification]:
    certifications: list[ImageCertification] = []
    for outcome in outcomes:
        if outcome.id not in specs:
            raise ContractError(f"Unknown image id in raw results: {outcome.id!r}")
        certifications.append(evaluate_contract_outcome(specs[outcome.id], outcome))
    return certifications


def _resolve_cache_arg(raw_path: str | None) -> Path:
    return Path(raw_path) if raw_path else resolve_default_cert_cache()


def _handle_record_certification(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    manifest = load_manifest(manifest_path)
    certifications = _evaluate_all_outcomes(manifest.by_id(), _load_outcomes_for_recording(args))
    report = write_certification_report(
        cache_path=_resolve_cache_arg(args.cache_file),
        manifest_sha256=compute_manifest_sha256(manifest_path),
        certifications=certifications,
    )
    failed_count = sum(c.status != "PASSED" for c in certifications)
    payload = {
        "certified_at": report.certified_at,
        "summary_sha256": report.summary_sha256,
        "passed": len(certifications) - failed_count,
        "failed": failed_count,
        "results": [c.to_dict() for c in certifications],
    }
    _emit_json_args(payload, args)
    return 1 if failed_count else 0


def _emit_rotate_output(summary: Any, args: argparse.Namespace) -> None:
    if args.json:
        _emit_json_args(summary.to_dict(), args)
        return
    sys.stdout.write(
        f"[{summary.mode}] certified={summary.certified} "
        f"files_scanned={summary.files_scanned} files_changed={summary.files_changed} "
        f"replacements={summary.total_replacements} "
        f"manifest_updated={summary.manifest_updated}\n"
    )


def _rotate_exit_code(args: argparse.Namespace, apply_mode: bool, replacements: int) -> int:
    if args.strict and not apply_mode and replacements > 0:
        return 10
    return 0


def _handle_rotate(args: argparse.Namespace) -> int:
    options = RotateOptions(
        manifest_path=Path(args.manifest),
        repo_paths=tuple(Path(p) for p in (args.repo or ())),
        apply=bool(args.apply),
        cache_path=_resolve_cache_arg(args.cache_file),
    )
    summary = rotate_repositories(options)
    if args.report_md:
        write_rotation_report_md(summary, Path(args.report_md))
    _emit_rotate_output(summary, args)
    return _rotate_exit_code(args, options.apply, summary.total_replacements)


def _handle_audit_sources(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest)).filter_group(args.group)
    report = audit_docker_qa_sources(
        manifest,
        Path(args.docker_qa_dir),
        include_matrix=bool(args.include_matrix),
    )
    if args.json:
        _emit_json_args(report.to_dict(), args)
    else:
        tag = "OK" if report.ok else "FAIL"
        sys.stdout.write(
            f"[audit-sources] {tag} checked={report.checked_images} "
            f"issues={len(report.issues)} matrix_targets={len(report.matrix_targets)}\n"
        )
    return 0 if report.ok else 1


def _handle_export_lock(args: argparse.Namespace) -> int:
    manifest_path = Path(args.manifest)
    output_path = Path(args.output)
    result = export_lockfile(
        manifest_path=manifest_path,
        output_path=output_path,
        cache_path=_resolve_cache_arg(args.cache_file),
        group=args.group,
    )
    if args.cosign_key:
        sidecar = sign_lockfile_cosign(
            output_path,
            Path(args.cosign_key),
            forbidden_roots=(manifest_path.resolve().parent,),
        )
        result = LockfileExportResult(
            output_path=result.output_path,
            lockfile_sha256=result.lockfile_sha256,
            manifest_sha256=result.manifest_sha256,
            image_count=result.image_count,
            certified_at=result.certified_at,
            sha256_sidecar_path=result.sha256_sidecar_path,
            hmac_sidecar_path=result.hmac_sidecar_path,
            hmac_sha256=result.hmac_sha256,
            cosign_sidecar_path=str(sidecar),
        )
    if args.json:
        _emit_json_args(result.to_dict(), args)
    else:
        sys.stdout.write(
            f"Exported {result.output_path} "
            f"({result.image_count} images, {result.lockfile_sha256})\n"
        )
    return 0


def _handle_verify_lock(args: argparse.Namespace) -> int:
    lock_path = Path(args.lockfile)
    lock_sha, hmac_tag = verify_lockfile_sidecars(lock_path)
    pub_path = Path(args.cosign_pub) if args.cosign_pub else None
    cosign_status, errors = verify_lockfile_cosign(
        lock_path, pub_path, require_cosign=bool(args.require_cosign)
    )
    valid = not errors
    payload = {
        "valid": valid,
        "lockfile": str(lock_path),
        "lockfile_sha256": lock_sha,
        "hmac_verified": hmac_tag is not None,
        "cosign_status": cosign_status,
        "errors": errors,
    }
    if args.json:
        _emit_json_args(payload, args)
    else:
        tag = "OK" if valid else "FAILED"
        sys.stdout.write(f"[verify-lock] {tag} ({lock_sha}, cosign={cosign_status})\n")
    return 0 if valid else 1


def _handle_verify_cosign(args: argparse.Namespace) -> int:
    manifest = load_manifest(Path(args.manifest)).filter_group(args.group)
    results = verify_oci_images_cosign(manifest, Path(args.pub))
    failed = sum(not item["verified"] for item in results)
    payload = {
        "valid": failed == 0,
        "total": len(results),
        "verified": len(results) - failed,
        "failed": failed,
        "results": results,
    }
    if args.json:
        _emit_json_args(payload, args)
    else:
        sys.stdout.write(
            f"[verify-cosign] verified={len(results) - failed}/{len(results)} failed={failed}\n"
        )
    return 0 if failed == 0 else 1


COMMAND_HANDLERS: dict[str, Callable[[argparse.Namespace], int]] = {
    "check": _handle_check,
    "plan-contracts": _handle_plan_contracts,
    "record-certification": _handle_record_certification,
    "rotate": _handle_rotate,
    "audit-sources": _handle_audit_sources,
    "export-lock": _handle_export_lock,
    "verify-lock": _handle_verify_lock,
    "verify-cosign": _handle_verify_cosign,
}


def _add_common_flags(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--manifest", default=str(DEFAULT_MANIFEST), help="Path to fleet-manifest.json"
    )
    sub.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Emit compact JSON output"
    )
    sub.add_argument(
        "--limit",
        type=int,
        default=argparse.SUPPRESS,
        help="Max list items in --json stdout (default: 20; 0=unlimited)",
    )
    sub.add_argument(
        "--full",
        action="store_true",
        default=argparse.SUPPRESS,
        help="Disable --limit truncation in --json stdout",
    )


def _add_group_flag(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--group",
        choices=sorted(VALID_IMAGE_GROUPS),
        default=None,
        help="Restrict to image group (ops-11x, qa-11x, or third-party)",
    )


def _add_cache_flag(sub: argparse.ArgumentParser) -> None:
    sub.add_argument(
        "--cache-file",
        "--cert-cache",
        dest="cache_file",
        default=None,
        help="Certification cache file path (defaults to XDG cache directory)",
    )


def _configure_subcommands(subparsers: argparse._SubParsersAction[argparse.ArgumentParser]) -> None:
    p_check = subparsers.add_parser("check", help="Inspect upstream OCI digests via HEAD/GET")
    _add_common_flags(p_check)
    _add_group_flag(p_check)
    p_check.add_argument("--workers", type=int, default=8, help="Concurrent registry workers")
    p_check.add_argument("--timeout", type=float, default=15.0, help="HTTP timeout in seconds")
    p_check.add_argument("--output", default="", help="Optional JSON report output file")

    p_plan = subparsers.add_parser("plan-contracts", help="Generate serialized certification plan")
    _add_common_flags(p_plan)
    _add_group_flag(p_plan)
    p_plan.add_argument("--check-report", default="", help="Optional check JSON report path")
    p_plan.add_argument("--all", action="store_true", help="Include all manifest images")
    p_plan.add_argument(
        "--only", action="append", default=[], help="Restrict to image id (repeatable)"
    )
    p_plan.add_argument("--emit-dir", default="", help="Optional dir to emit shell-safe job files")

    p_rec = subparsers.add_parser("record-certification", help="Evaluate raw results & write cache")
    _add_common_flags(p_rec)
    p_rec.add_argument("--results", default="", help="JSON file of raw probe+Trivy results")
    p_rec.add_argument("--results-dir", default="", help="Directory of per-slot raw results")
    _add_cache_flag(p_rec)

    p_rot = subparsers.add_parser("rotate", help="Dry-run or atomically apply certified rotations")
    _add_common_flags(p_rot)
    mode = p_rot.add_mutually_exclusive_group()
    mode.add_argument("--dry-run", action="store_true", help="Preview changes without writing")
    mode.add_argument("--apply", action="store_true", help="Apply certified changes atomically")
    p_rot.add_argument("--repo", action="append", required=True, help="Target local repo path")
    p_rot.add_argument(
        "--strict",
        action="store_true",
        help="Exit with code 10 in --dry-run mode if pending digest drift is detected",
    )
    p_rot.add_argument(
        "--report-md",
        default="",
        help="Optional path to atomically write an auditable Markdown rotation summary",
    )
    _add_cache_flag(p_rot)

    p_audit = subparsers.add_parser(
        "audit-sources",
        help="Cross-check fleet-manifest.json against local docker-qa bakefiles and buildqa.sh",
    )
    _add_common_flags(p_audit)
    _add_group_flag(p_audit)
    p_audit.add_argument(
        "--docker-qa-dir",
        required=True,
        help="Local docker-qa source tree directory (read-only)",
    )
    p_audit.add_argument(
        "--include-matrix",
        action="store_true",
        help="Include secondary LTS version matrix declarations parsed from docker-bake.hcl",
    )

    p_lock = subparsers.add_parser("export-lock", help="Export deterministic fleet.lock.json")
    _add_common_flags(p_lock)
    _add_group_flag(p_lock)
    p_lock.add_argument("--output", default=str(DEFAULT_LOCK_OUTPUT), help="Output lockfile path")
    p_lock.add_argument(
        "--cosign-key",
        default=None,
        help="Optional external Cosign private PEM key for detached .cosign.bundle sidecar",
    )
    _add_cache_flag(p_lock)

    p_vlock = subparsers.add_parser(
        "verify-lock", help="Verify fleet.lock.json SHA-256, HMAC, and Cosign sidecars offline"
    )
    p_vlock.add_argument(
        "--lockfile", default=str(DEFAULT_LOCK_OUTPUT), help="Path to fleet.lock.json"
    )
    p_vlock.add_argument("--cosign-pub", default=None, help="Cosign public PEM key path")
    p_vlock.add_argument(
        "--require-cosign", action="store_true", help="Fail closed unless Cosign sidecar verifies"
    )
    p_vlock.add_argument(
        "--json", action="store_true", default=argparse.SUPPRESS, help="Emit compact JSON output"
    )
    p_vlock.add_argument(
        "--limit", type=int, default=argparse.SUPPRESS, help="Max list items in --json stdout"
    )
    p_vlock.add_argument(
        "--full", action="store_true", default=argparse.SUPPRESS, help="Disable JSON truncation"
    )

    p_vcos = subparsers.add_parser(
        "verify-cosign", help="Verify pinned @sha256 OCI image signatures with Cosign (read-only)"
    )
    _add_common_flags(p_vcos)
    _add_group_flag(p_vcos)
    p_vcos.add_argument("--pub", required=True, help="Cosign public PEM key path")


def build_parser() -> argparse.ArgumentParser:
    """Build top-level CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="fleet-sync",
        description="Local-first OCI digest verifier, contract certifier, and atomic rotator.",
        epilog=(
            "Examples:\n"
            "  fleet-sync export-lock --output dist/fleet.lock.json --cosign-key /k.key --json\n"
            "  fleet-sync verify-lock --lockfile dist/fleet.lock.json --cosign-pub /k.pub --json\n"
            "  fleet-sync verify-cosign --pub /k.pub --group qa-11x --json\n"
            "Exit codes: 0=OK, 1=FAIL/TAMPER, 10=DRIFT_STALE, 20=BROKEN_404|ARCH_MISMATCH"
        ),
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=f"qa-11x-fleet-sync {__version__}")
    parser.add_argument("--json", action="store_true", default=False, help="Emit compact JSON")
    parser.add_argument(
        "--limit", type=int, default=DEFAULT_JSON_LIMIT, help="Max items in --json stdout"
    )
    parser.add_argument("--full", action="store_true", default=False, help="Disable truncation")
    subparsers = parser.add_subparsers(dest="command", required=True)
    _configure_subcommands(subparsers)
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    """Run CLI command and return process exit code."""
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    handler = COMMAND_HANDLERS[args.command]
    try:
        return handler(args)
    except (
        ManifestError,
        ContractError,
        RotationError,
        SourceAuditError,
        KeyError,
        ValueError,
    ) as exc:
        if getattr(args, "json", False):
            _emit_json({"status": "ERROR", "error": str(exc)})
        else:
            sys.stderr.write(f"ERROR: {exc}\n")
        return 1
