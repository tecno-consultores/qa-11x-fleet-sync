# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Embedded offline laboratory verifier for qa-11x-fleet-sync (REQ-005).

Executes trimodal fixtures (virgin, nominal R2, degraded) and adversarial negative
mutants inside an ephemeral /tmp workspace, asserting < 60s runtime and strict
Zero-Footprint immutability across tests/lab/.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import tempfile
import time
import urllib.request
from datetime import UTC, datetime
from pathlib import Path

from fleet_sync.cert_cache import (
    ContractError,
    ImageCertification,
    load_and_verify_certification,
    write_certification_report,
)
from fleet_sync.lockfile import (
    export_lockfile,
    sidecar_sha256_path,
    verify_lockfile_sidecars,
)
from fleet_sync.manifest import (
    ImageSpec,
    ManifestError,
    TrivyGate,
    compute_manifest_sha256,
    load_manifest,
)
from fleet_sync.oci_client import (
    CheckStatus,
    HttpRequest,
    HttpResponse,
    OciRegistryClient,
    _HttpsOnlyRedirectHandler,
)
from fleet_sync.rotator import RotateOptions, RotationError, rotate_repositories

LAB_ROOT = Path(__file__).resolve().parent
FIXTURES_DIR = LAB_ROOT / "fixtures"
MUTANTS_DIR = LAB_ROOT / "mutants"
MAX_RUNTIME_SECONDS = 60.0
FIXED_NOW = datetime(2026, 12, 14, 12, 0, 0, tzinfo=UTC)

NEW_BASH = "sha256:" + "1" * 8 + "b" * 56
NEW_PY = "sha256:" + "2" * 8 + "d" * 56


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(message)


def _snapshot_tree(root: Path) -> dict[str, str]:
    hashes: dict[str, str] = {}
    for path in sorted(root.rglob("*")):
        if "__pycache__" in path.parts or not path.is_file():
            continue
        rel = path.relative_to(root).as_posix()
        hashes[rel] = hashlib.sha256(path.read_bytes()).hexdigest()
    return hashes


def _verify_virgin(work_root: Path) -> None:
    """REQ-005 virgin: uncertified apply blocks fail-closed; export-lock emits certified:false."""
    virgin_dir = work_root / "virgin"
    shutil.copytree(FIXTURES_DIR / "virgin", virgin_dir)
    manifest_path = virgin_dir / "fleet-manifest.json"
    missing_cache = virgin_dir / "missing-cert.json"
    repo_dir = virgin_dir / "empty-repo"
    repo_dir.mkdir()

    blocked = False
    try:
        rotate_repositories(
            RotateOptions(
                manifest_path=manifest_path,
                repo_paths=(repo_dir,),
                apply=True,
                cache_path=missing_cache,
            )
        )
    except RotationError:
        blocked = True
    _require(blocked, "Virgin fixture failed to block uncertified rotate --apply")

    lock_path = virgin_dir / "fleet.lock.json"
    res = export_lockfile(manifest_path, lock_path, cache_path=missing_cache)
    data = json.loads(lock_path.read_text(encoding="utf-8"))
    _require(res.certified_at is None, "Virgin export-lock must emit certified_at=None")
    _require(data["schema_version"] == "1.0", "Virgin lockfile schema_version must be 1.0")
    _require(all(img["certified"] is False for img in data["images"]), "Virgin images uncertified")


def _build_nominal_certs() -> list[ImageCertification]:
    return [
        ImageCertification(
            id="bash-qa",
            repo="sinfallas/base-bash-qa",
            tag="latest",
            digest=NEW_BASH,
            status="PASSED",
            non_root_ok=True,
            probes_passed=1,
            probes_total=1,
            trivy_high=0,
            trivy_critical=0,
            trivy_ok=True,
        ),
        ImageCertification(
            id="python-uv-3.15",
            repo="sinfallas/base-python-uv",
            tag="3.15",
            digest=NEW_PY,
            status="PASSED",
            non_root_ok=True,
            probes_passed=1,
            probes_total=1,
            trivy_high=0,
            trivy_critical=0,
            trivy_ok=True,
        ),
    ]


def _verify_nominal_r2(work_root: Path) -> None:
    """REQ-001/REQ-005 nominal R2: dry-run -> apply -> immediate export-lock keeps certified."""
    nom_dir = work_root / "nominal"
    shutil.copytree(FIXTURES_DIR / "nominal", nom_dir)
    manifest_path = nom_dir / "fleet-manifest.json"
    repo_dir = nom_dir / "repo"
    cache_path = nom_dir / "xdg-cache" / "qa-11x-fleet-sync" / "fleet-certification.json"

    pre_sha = compute_manifest_sha256(manifest_path)
    cert_report = write_certification_report(cache_path, pre_sha, _build_nominal_certs())

    dry = rotate_repositories(
        RotateOptions(
            manifest_path=manifest_path, repo_paths=(repo_dir,), apply=False, cache_path=cache_path
        )
    )
    _require(dry.certified is True and dry.manifest_updated is False, "Dry-run must not mutate")
    _require(dry.files_changed == 2, f"Expected 2 changed files, got {dry.files_changed}")

    applied = rotate_repositories(
        RotateOptions(
            manifest_path=manifest_path, repo_paths=(repo_dir,), apply=True, cache_path=cache_path
        )
    )
    _require(applied.manifest_updated is True, "rotate --apply must update manifest")
    _require((cache_path.stat().st_mode & 0o777) == 0o600, "Re-anchored cache must stay 0600")
    makefile_text = (repo_dir / "Makefile").read_text(encoding="utf-8")
    _require("@sha256:11111111..." in makefile_text, "Short prefix must be rotated")

    lock_path = nom_dir / "fleet.lock.json"
    lock_res = export_lockfile(manifest_path, lock_path, cache_path=cache_path)
    lock_data = json.loads(lock_path.read_text(encoding="utf-8"))
    _require(lock_res.certified_at == cert_report.certified_at, "R2 must preserve certified_at")
    _require(lock_data["schema_version"] == "1.0", "Lockfile schema_version must stay 1.0")
    _require(
        all(img["certified"] is True for img in lock_data["images"]),
        "R2 immediate export-lock must preserve certified=True",
    )
    verified_sha, verified_hmac = verify_lockfile_sidecars(lock_path)
    _require(verified_sha == lock_res.lockfile_sha256, "v1.0.0 .sha256 sidecar must verify")
    _require(verified_hmac is None, "Unsigned lab export must not emit HMAC")
    sha_sidecar = sidecar_sha256_path(lock_path)
    sha_sidecar.write_text("0" * 64 + "  fleet.lock.json\n", encoding="utf-8")
    tamper_rejected = False
    try:
        verify_lockfile_sidecars(lock_path)
    except ManifestError:
        tamper_rejected = True
    _require(tamper_rejected, "Tampered .sha256 sidecar must fail closed")


def _assert_raises_contract_error(cache_path: Path, expected_sha: str | None) -> None:
    raised = False
    try:
        load_and_verify_certification(
            cache_path, expected_manifest_sha256=expected_sha, now=FIXED_NOW
        )
    except ContractError:
        raised = True
    _require(raised, f"Expected ContractError for degraded cache {cache_path.name}")


def _assert_raises_manifest_error(manifest_path: Path) -> None:
    raised = False
    try:
        load_manifest(manifest_path)
    except ManifestError:
        raised = True
    _require(raised, f"Expected ManifestError for {manifest_path.name}")


def _verify_degraded() -> None:
    """REQ-005 degraded: expired/tampered/mismatched cache, unpinned digest, duplicate keys."""
    deg = FIXTURES_DIR / "degraded"
    _assert_raises_manifest_error(deg / "duplicate-keys-manifest.badjson")
    _assert_raises_manifest_error(deg / "unpinned-manifest.json")
    _assert_raises_contract_error(deg / "expired-cert.json", None)
    _assert_raises_contract_error(deg / "tampered-cert.json", None)
    _assert_raises_contract_error(
        deg / "mismatched-manifest-cert.json",
        "sha256:" + "0" * 64,
    )


def _verify_symlink_escape_mutant(work_root: Path) -> None:
    """REQ-003/REQ-005 SEC-PATH-01: symlink escape outside repo root must never be modified."""
    mut_dir = work_root / "symlink-mutant"
    shutil.copytree(FIXTURES_DIR / "nominal", mut_dir)
    manifest_path = mut_dir / "fleet-manifest.json"
    repo_dir = mut_dir / "repo"
    outside = mut_dir / "outside_secret.txt"
    old_ref = "sinfallas/base-bash-qa@sha256:99999999" + "a" * 56
    outside.write_text(f"secret: {old_ref}\n", encoding="utf-8")
    os.symlink(outside, repo_dir / "escape.yml")

    cache_path = mut_dir / "cert.json"
    write_certification_report(
        cache_path, compute_manifest_sha256(manifest_path), _build_nominal_certs()
    )
    rotate_repositories(
        RotateOptions(
            manifest_path=manifest_path, repo_paths=(repo_dir,), apply=True, cache_path=cache_path
        )
    )
    _require(old_ref in outside.read_text(encoding="utf-8"), "Symlink target outside repo mutated")


class _RealmCaptureTransport:
    def __init__(self, realm_url: str) -> None:
        self._realm_url = realm_url
        self.requested_urls: list[str] = []

    def send(self, req: HttpRequest) -> HttpResponse:
        self.requested_urls.append(req.url)
        return HttpResponse(
            401, {"www-authenticate": f'Bearer realm="{self._realm_url}",service="reg"'}, b""
        )


def _verify_ssrf_and_redirect_mutants() -> None:
    """REQ-002/REQ-005: cross-host Authorization strip and private/link-local realm SSRF block."""
    handler = _HttpsOnlyRedirectHandler()
    req = urllib.request.Request(
        "https://registry-1.docker.io/v2/demo/manifests/latest",
        headers={"Authorization": "Bearer fake-token-1234567890"},
    )
    cross = handler.redirect_request(req, None, 302, "Found", {}, "https://cdn.other.example/blob")
    _require(cross is not None, "Cross-host HTTPS redirect must return Request")
    assert cross is not None
    all_keys = {k.lower() for k in cross.headers} | {k.lower() for k in cross.unredirected_hdrs}
    _require("authorization" not in all_keys, "Cross-host redirect leaked Authorization header")

    realms_data = json.loads((MUTANTS_DIR / "ssrf-realms.json").read_text(encoding="utf-8"))
    spec = ImageSpec(
        id="ssrf-probe",
        repo="sinfallas/base-bash-qa",
        tag="latest",
        digest=NEW_BASH,
        required_platforms=("linux/amd64",),
        require_non_root=True,
        trivy_gate=TrivyGate(),
    )
    for bad_realm in realms_data["forbidden_realms"]:
        transport = _RealmCaptureTransport(str(bad_realm))
        res = OciRegistryClient(transport=transport).check_image(spec)
        _require(res.status == CheckStatus.ERROR, f"SSRF realm not rejected: {bad_realm}")
        _require(len(transport.requested_urls) == 1, f"SSRF request leaked to {bad_realm}")


def _verify_cosign_mutant(work_root: Path) -> None:
    """Offline Cosign detached sidecar roundtrip + 1-byte tamper mutant (M49)."""
    cosign_bin = shutil.which("cosign")
    if cosign_bin is None:
        return
    import subprocess

    from fleet_sync.cosign import sidecar_cosign_path, sign_lockfile_cosign, verify_lockfile_cosign

    key_dir = work_root / "lab-cosign-keys"
    key_dir.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["COSIGN_PASSWORD"] = ""
    subprocess.run(
        [cosign_bin, "generate-key-pair"],
        cwd=str(key_dir),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    lock_path = work_root / "cosign-lock" / "fleet.lock.json"
    export_lockfile(
        manifest_path=LAB_ROOT.parent.parent / "fleet-manifest.json",
        output_path=lock_path,
        cache_path=work_root / "no-cache.json",
        group="qa-11x",
    )
    before_bytes = lock_path.read_bytes()
    sign_lockfile_cosign(lock_path, key_dir / "cosign.key")
    _require(lock_path.read_bytes() == before_bytes, "I1 violation: lockfile mutated")
    st_ok, err_ok = verify_lockfile_cosign(lock_path, key_dir / "cosign.pub", require_cosign=True)
    _require(st_ok == "verified" and not err_ok, f"Cosign roundtrip failed: {err_ok}")
    sc_path = sidecar_cosign_path(lock_path)
    sc_doc = json.loads(sc_path.read_text(encoding="utf-8"))
    sig = str(sc_doc["messageSignature"]["signature"])
    sc_doc["messageSignature"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    sc_path.write_text(json.dumps(sc_doc), encoding="utf-8")
    st_bad, _ = verify_lockfile_cosign(lock_path, key_dir / "cosign.pub", require_cosign=True)
    _require(st_bad == "invalid", "Tampered Cosign sidecar passed verify")


def _verify_mutants(work_root: Path) -> None:
    _assert_raises_manifest_error(MUTANTS_DIR / "truncated-digest-manifest.json")
    _assert_raises_manifest_error(MUTANTS_DIR / "path-traversal-manifest.json")
    _verify_symlink_escape_mutant(work_root)
    _verify_ssrf_and_redirect_mutants()
    _verify_cosign_mutant(work_root)


def _verify_token_economy(work_root: Path) -> None:
    """Verify QA-AI-TOKEN-ECON-01: compact ANSI-free JSON, PASS<=2KB, FAIL<=8KB, docs<=4KB/8KB."""
    import contextlib
    import io

    from fleet_sync.cli import _emit_json
    from fleet_sync.cli import main as cli_main

    repo_root = LAB_ROOT.parent.parent
    _require((repo_root / "llms.txt").stat().st_size <= 4096, "llms.txt exceeds 4096 B")
    _require((repo_root / "AGENTS.md").stat().st_size <= 8192, "AGENTS.md exceeds 8192 B")

    lock_out = work_root / "token-econ" / "fleet.lock.json"
    pass_buf = io.StringIO()
    with contextlib.redirect_stdout(pass_buf):
        rc_pass = cli_main(
            [
                "export-lock",
                "--manifest",
                str(repo_root / "fleet-manifest.json"),
                "--output",
                str(lock_out),
                "--cache-file",
                str(work_root / "no-cache.json"),
                "--group",
                "qa-11x",
                "--json",
            ]
        )
    pass_raw = pass_buf.getvalue().strip()
    _require(rc_pass == 0, "PASS export-lock --json returned non-zero")
    _require("\n" not in pass_raw and "\x1b[" not in pass_raw, "PASS JSON not compact/ANSI-free")
    _require(len(pass_raw.encode("utf-8")) <= 2048, "PASS --json exceeded 2048 B")

    # Massive synthetic FAIL (>30 image failures -> bounded <= 8192 B with truncated=true)
    fail_buf = io.StringIO()
    massive = {
        "valid": False,
        "failed": 35,
        "results": [
            {"id": f"img-{i:03d}", "verified": False, "error": "\x1b[31mFAIL\x1b[0m"}
            for i in range(35)
        ],
    }
    with contextlib.redirect_stdout(fail_buf):
        _emit_json(massive, limit=15, full=False)
    fail_raw = fail_buf.getvalue().strip()
    _require("\n" not in fail_raw and "\x1b[" not in fail_raw, "FAIL JSON not compact/ANSI-free")
    _require(len(fail_raw.encode("utf-8")) <= 8192, "Massive FAIL --json exceeded 8192 B")
    fail_doc = json.loads(fail_raw)
    _require(fail_doc.get("truncated") is True, "Massive FAIL missing truncated=true")
    _require(int(fail_doc.get("remaining", 0)) == 20, "Massive FAIL wrong remaining count")


def run_lab() -> int:
    """Execute full offline embedded laboratory and verify Zero-Footprint + <60s budget."""
    started = time.monotonic()
    before_hashes = _snapshot_tree(LAB_ROOT)
    with tempfile.TemporaryDirectory(prefix="fleet-sync-lab-") as tmp_dir:
        work_root = Path(tmp_dir)
        _verify_virgin(work_root)
        _verify_nominal_r2(work_root)
        _verify_degraded()
        _verify_mutants(work_root)
        _verify_token_economy(work_root)
    elapsed = time.monotonic() - started
    after_hashes = _snapshot_tree(LAB_ROOT)
    _require(before_hashes == after_hashes, "Zero-Footprint violation: tests/lab/ was mutated")
    _require(elapsed < MAX_RUNTIME_SECONDS, f"Lab exceeded 60s budget ({elapsed:.2f}s)")
    print(
        "[qa-lab] PASS virgin+nominal(R2)+degraded+mutants+token-econ "
        f"(Zero-Footprint verified, {elapsed:.2f}s < 60.0s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(run_lab())
