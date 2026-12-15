# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Signed certification cache persistence and tamper/expiry verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from fleet_sync.manifest import (
    ManifestError,
    load_strict_json,
    validate_digest,
    write_text_atomic,
)

CERT_SCHEMA_VERSION = "1.0"
DEFAULT_CERT_CACHE = Path(".agents/.cache/fleet-certification.json")
DEFAULT_CERT_MAX_AGE_SECONDS = 86400
XDG_CACHE_APP_DIR = "qa-11x-fleet-sync"
CERT_CACHE_FILENAME = "fleet-certification.json"
FLEET_SIGNING_KEY_ENV = "FLEET_SIGNING_KEY"
HMAC_PREFIX = "hmac-sha256:"
_HMAC_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def resolve_signing_key(explicit_key: str | None = None) -> str | None:
    """Resolve optional HMAC-SHA256 signing key from explicit arg or FLEET_SIGNING_KEY env."""
    raw = explicit_key if explicit_key is not None else os.environ.get(FLEET_SIGNING_KEY_ENV, "")
    stripped = raw.strip()
    return stripped or None


def resolve_default_cert_cache() -> Path:
    """Resolve default certification cache path honoring FLEET_SYNC_CACHE_DIR and XDG."""
    explicit_dir = os.environ.get("FLEET_SYNC_CACHE_DIR", "").strip()
    if explicit_dir:
        return Path(explicit_dir) / CERT_CACHE_FILENAME
    xdg_home = os.environ.get("XDG_CACHE_HOME", "").strip()
    cache_root = Path(xdg_home) if xdg_home else Path.home() / ".cache"
    return cache_root / XDG_CACHE_APP_DIR / CERT_CACHE_FILENAME


class ContractError(ValueError):
    """Raised when contract planning or certification verification fails."""


@dataclass(frozen=True)
class ImageCertification:
    """Recorded certification outcome for a single candidate image."""

    id: str
    repo: str
    tag: str
    digest: str
    status: str
    non_root_ok: bool
    probes_passed: int
    probes_total: int
    trivy_high: int
    trivy_critical: int
    trivy_ok: bool
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        """Serialize certification entry to deterministic dictionary."""
        return {
            "id": self.id,
            "repo": self.repo,
            "tag": self.tag,
            "digest": self.digest,
            "status": self.status,
            "non_root_ok": self.non_root_ok,
            "probes_passed": self.probes_passed,
            "probes_total": self.probes_total,
            "trivy_high": self.trivy_high,
            "trivy_critical": self.trivy_critical,
            "trivy_ok": self.trivy_ok,
            "error": self.error,
        }


@dataclass(frozen=True)
class CertificationReport:
    """Verified certification cache artifact stored in .agents/.cache/."""

    schema_version: str
    certified_at: str
    manifest_sha256: str
    summary_sha256: str
    results: dict[str, ImageCertification]
    hmac_sha256: str | None = None


def compute_results_sha256(results: dict[str, ImageCertification]) -> str:
    """Compute canonical SHA-256 summary over certified image results."""
    ordered = {key: results[key].to_dict() for key in sorted(results)}
    canonical = json.dumps(ordered, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return f"sha256:{hashlib.sha256(canonical).hexdigest()}"


def compute_cert_hmac(report: CertificationReport, signing_key: str) -> str:
    """Compute keyed HMAC-SHA256 attestation over canonical certification metadata."""
    envelope = {
        "schema_version": report.schema_version,
        "certified_at": report.certified_at,
        "manifest_sha256": report.manifest_sha256,
        "summary_sha256": report.summary_sha256,
    }
    canonical = json.dumps(envelope, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return f"{HMAC_PREFIX}{digest}"


def _write_report_payload(cache_path: Path, report: CertificationReport) -> None:
    payload: dict[str, Any] = {
        "schema_version": report.schema_version,
        "certified_at": report.certified_at,
        "manifest_sha256": report.manifest_sha256,
        "summary_sha256": report.summary_sha256,
        "results": {k: v.to_dict() for k, v in report.results.items()},
    }
    if report.hmac_sha256 is not None:
        payload["hmac_sha256"] = report.hmac_sha256
    cache_path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(cache_path.parent, 0o700)
    write_text_atomic(cache_path, json.dumps(payload, indent=2) + "\n", mode=0o600)


def _seal_report(report: CertificationReport, signing_key: str | None) -> CertificationReport:
    if signing_key is None:
        return report
    return CertificationReport(
        schema_version=report.schema_version,
        certified_at=report.certified_at,
        manifest_sha256=report.manifest_sha256,
        summary_sha256=report.summary_sha256,
        results=report.results,
        hmac_sha256=compute_cert_hmac(report, signing_key),
    )


def write_certification_report(
    cache_path: Path,
    manifest_sha256: str,
    certifications: list[ImageCertification],
    certified_at: datetime | None = None,
) -> CertificationReport:
    """Persist certified results atomically to the certification cache file."""
    ts = (certified_at or datetime.now(UTC)).astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    results_map = {item.id: item for item in sorted(certifications, key=lambda c: c.id)}
    summary = compute_results_sha256(results_map)
    base_report = CertificationReport(
        schema_version=CERT_SCHEMA_VERSION,
        certified_at=ts,
        manifest_sha256=manifest_sha256,
        summary_sha256=summary,
        results=results_map,
    )
    report = _seal_report(base_report, resolve_signing_key())
    _write_report_payload(cache_path, report)
    return report


def reanchor_certification_manifest(
    cache_path: Path,
    report: CertificationReport,
    new_manifest_sha256: str,
) -> CertificationReport:
    """Atomically re-anchor manifest_sha256 in a verified certification cache (R2)."""
    validated_sha = validate_digest(new_manifest_sha256, "manifest_sha256")
    if report.summary_sha256 != compute_results_sha256(report.results):
        raise ContractError("Refusing to re-anchor certification with invalid summary_sha256")
    signing_key = resolve_signing_key()
    if report.hmac_sha256 is not None and signing_key is None:
        raise ContractError("FLEET_SIGNING_KEY is required to re-anchor HMAC-sealed certification")
    base_reanchored = CertificationReport(
        schema_version=report.schema_version,
        certified_at=report.certified_at,
        manifest_sha256=validated_sha,
        summary_sha256=report.summary_sha256,
        results=report.results,
    )
    reanchored = _seal_report(base_reanchored, signing_key)
    _write_report_payload(cache_path, reanchored)
    return reanchored


def _parse_cert_entry(image_id: str, raw: Any) -> ImageCertification:
    if not isinstance(raw, dict):
        raise ContractError(f"Certification entry {image_id!r} must be an object")
    digest = validate_digest(raw.get("digest"), f"cert[{image_id}].digest")
    status = str(raw.get("status", ""))
    if status not in {"PASSED", "FAILED"}:
        raise ContractError(f"Invalid certification status for {image_id!r}: {status!r}")
    return ImageCertification(
        id=str(raw.get("id", image_id)),
        repo=str(raw.get("repo", "")),
        tag=str(raw.get("tag", "")),
        digest=digest,
        status=status,
        non_root_ok=bool(raw.get("non_root_ok", False)),
        probes_passed=int(raw.get("probes_passed", 0)),
        probes_total=int(raw.get("probes_total", 0)),
        trivy_high=int(raw.get("trivy_high", 0)),
        trivy_critical=int(raw.get("trivy_critical", 0)),
        trivy_ok=bool(raw.get("trivy_ok", False)),
        error=str(raw.get("error", "")),
    )


def _verify_cert_timestamp(certified_at: str, max_age_seconds: int, now: datetime) -> None:
    try:
        parsed = datetime.strptime(certified_at, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise ContractError(f"Invalid certified_at timestamp: {certified_at!r}") from exc
    age = (now.astimezone(UTC) - parsed).total_seconds()
    if age < -300 or age > max_age_seconds:
        raise ContractError(f"Certification cache expired or out of window (age={int(age)}s)")


def _read_cert_payload(cache_path: Path) -> dict[str, Any]:
    if not cache_path.is_file():
        raise ContractError(f"Certification file not found: {cache_path}")
    try:
        data = load_strict_json(cache_path.read_text(encoding="utf-8"), source=str(cache_path))
    except ManifestError as exc:
        raise ContractError(str(exc)) from exc
    if not isinstance(data, dict) or data.get("schema_version") != CERT_SCHEMA_VERSION:
        raise ContractError("Unsupported or invalid certification schema")
    return data


def _verify_cert_results(data: dict[str, Any]) -> tuple[str, dict[str, ImageCertification]]:
    raw_results = data.get("results")
    if not isinstance(raw_results, dict):
        raise ContractError("Certification 'results' must be an object")
    parsed_results = {k: _parse_cert_entry(k, v) for k, v in raw_results.items()}
    summary = validate_digest(data.get("summary_sha256"), "summary_sha256")
    if summary != compute_results_sha256(parsed_results):
        raise ContractError("Certification summary_sha256 integrity mismatch")
    return summary, parsed_results


def _validate_hmac_tag(raw_hmac: Any) -> str:
    if not isinstance(raw_hmac, str) or not raw_hmac.startswith(HMAC_PREFIX):
        raise ContractError("Invalid certification hmac_sha256 format")
    hex_part = raw_hmac[len(HMAC_PREFIX) :]
    if not _HMAC_HEX_RE.match(hex_part):
        raise ContractError("Invalid certification hmac_sha256 hex digest")
    return raw_hmac


def _verify_cert_hmac(data: dict[str, Any], report: CertificationReport) -> str | None:
    raw_hmac = data.get("hmac_sha256")
    signing_key = resolve_signing_key()
    if raw_hmac is None:
        if signing_key is not None:
            raise ContractError("Certification cache missing required hmac_sha256 signature")
        return None
    stored_hmac = _validate_hmac_tag(raw_hmac)
    if signing_key is None:
        raise ContractError("FLEET_SIGNING_KEY is required to verify HMAC-sealed certification")
    expected = compute_cert_hmac(report, signing_key)
    if not hmac.compare_digest(stored_hmac, expected):
        raise ContractError("Certification hmac_sha256 integrity mismatch")
    return stored_hmac


def load_and_verify_certification(
    cache_path: Path,
    expected_manifest_sha256: str | None = None,
    max_age_seconds: int = DEFAULT_CERT_MAX_AGE_SECONDS,
    now: datetime | None = None,
) -> CertificationReport:
    """Load .agents/.cache/fleet-certification.json and fail closed on tamper/expiry."""
    data = _read_cert_payload(cache_path)
    cert_ts = str(data.get("certified_at", ""))
    _verify_cert_timestamp(cert_ts, max_age_seconds, now or datetime.now(UTC))
    manifest_hash = validate_digest(data.get("manifest_sha256"), "manifest_sha256")
    if expected_manifest_sha256 is not None and manifest_hash != expected_manifest_sha256:
        raise ContractError("Certification manifest_sha256 does not match current manifest")
    summary, parsed_results = _verify_cert_results(data)
    base_report = CertificationReport(
        schema_version=CERT_SCHEMA_VERSION,
        certified_at=cert_ts,
        manifest_sha256=manifest_hash,
        summary_sha256=summary,
        results=parsed_results,
    )
    verified_hmac = _verify_cert_hmac(data, base_report)
    return CertificationReport(
        schema_version=CERT_SCHEMA_VERSION,
        certified_at=cert_ts,
        manifest_sha256=manifest_hash,
        summary_sha256=summary,
        results=parsed_results,
        hmac_sha256=verified_hmac,
    )
