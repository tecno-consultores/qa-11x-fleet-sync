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
import socket
import sys
import tempfile
import time
import urllib.request
from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime
from functools import partial
from pathlib import Path
from typing import Any
from unittest.mock import patch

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
from fleet_sync.oci_transport import MAX_REDIRECTS, UrllibHttpsTransport, resolve_public_ip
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


class _OversizedResp:
    def __init__(self, body: bytes) -> None:
        self.status = 200
        self.headers: dict[str, str] = {}
        self._body = body

    def read(self, amt: int = -1) -> bytes:
        return self._body if amt < 0 else self._body[:amt]

    def __enter__(self) -> _OversizedResp:
        return self

    def __exit__(self, *_exc: object) -> None:
        return None


def _fake_lab_addrinfo(ip: str) -> list[tuple[Any, ...]]:
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    return [(family, socket.SOCK_STREAM, 6, "", (ip, 443))]


def _assert_value_error(fn: Callable[[], object], message: str) -> None:
    raised = False
    try:
        fn()
    except ValueError:
        raised = True
    _require(raised, message)


def _verify_dns_rebinding_mutants(realms_data: dict[str, Any]) -> None:
    """H-07 lab mutants: reject redirect-to-IMDS/loopback and DNS-rebinding hosts."""
    handler = _HttpsOnlyRedirectHandler()
    base_req = urllib.request.Request("https://registry-1.docker.io/v2/demo/manifests/latest")
    for bad_target in realms_data["forbidden_redirect_targets"]:
        target = str(bad_target)
        _assert_value_error(
            partial(handler.redirect_request, base_req, None, 302, "Found", {}, target),
            f"Forbidden redirect target not blocked: {target}",
        )
    for entry in realms_data["dns_rebinding_hosts"]:
        host = str(entry["host"])
        resolved_ip = str(entry["resolved_ip"])
        with patch.object(socket, "getaddrinfo", return_value=_fake_lab_addrinfo(resolved_ip)):
            _assert_value_error(
                partial(resolve_public_ip, host, 443),
                f"DNS-rebinding host not blocked: {host} -> {resolved_ip}",
            )
            url = f"https://{host}/secret"
            _assert_value_error(
                partial(handler.redirect_request, base_req, None, 302, "Found", {}, url),
                f"DNS-rebinding redirect not blocked: {url} -> {resolved_ip}",
            )


def _verify_hop_limit_and_oversized_mutant() -> None:
    """H-07 lab mutants: enforce <=5 redirect hops and MAX_RESPONSE_BYTES cap."""
    handler = _HttpsOnlyRedirectHandler()
    current = urllib.request.Request("https://registry-1.docker.io/v2/demo/manifests/latest")
    with patch.object(socket, "getaddrinfo", return_value=_fake_lab_addrinfo("93.184.216.34")):
        for hop in range(1, MAX_REDIRECTS + 1):
            nxt = handler.redirect_request(
                current, None, 302, "Found", {}, f"https://cdn.example/{hop}"
            )
            _require(nxt is not None, f"Hop {hop} unexpectedly returned None")
            assert nxt is not None
            current = nxt
        _assert_value_error(
            partial(
                handler.redirect_request,
                current,
                None,
                302,
                "Found",
                {},
                "https://cdn.example/too-many",
            ),
            "Redirect chain exceeding MAX_REDIRECTS was not blocked",
        )

    transport = UrllibHttpsTransport(max_response_bytes=32)
    with patch.object(transport._opener, "open", return_value=_OversizedResp(b"x" * 33)):
        _assert_value_error(
            partial(transport.send, HttpRequest("GET", "https://registry-1.docker.io/v2/", {})),
            "Oversized response body was not rejected",
        )


def _verify_ssrf_and_redirect_mutants() -> None:
    """REQ-002/REQ-005/H-07: cross-host auth strip, Pre-DNS SSRF, redirect, and size caps."""
    handler = _HttpsOnlyRedirectHandler()
    req = urllib.request.Request(
        "https://registry-1.docker.io/v2/demo/manifests/latest",
        headers={"Authorization": "Bearer fake-token-1234567890"},
    )
    with patch.object(socket, "getaddrinfo", return_value=_fake_lab_addrinfo("93.184.216.34")):
        cross = handler.redirect_request(
            req, None, 302, "Found", {}, "https://cdn.other.example/blob"
        )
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

    _verify_dns_rebinding_mutants(realms_data)
    _verify_hop_limit_and_oversized_mutant()


def _verify_cosign_mutant(work_root: Path) -> None:
    """Offline Cosign detached sidecar roundtrip + 1-byte tamper mutant (M49, fail-closed)."""
    cosign_bin = shutil.which("cosign")
    _require(
        cosign_bin is not None,
        "Cosign binary missing in PATH; silent skip is forbidden (CON-16)",
    )
    assert cosign_bin is not None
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


def _verify_ops_11x_group_export(work_root: Path) -> None:
    """C-01/H-04: export-lock --group ops-11x exports all 8 ops-11x images deterministically."""
    repo_root = LAB_ROOT.parent.parent
    lock_out = work_root / "ops-11x-lock" / "fleet.lock.json"
    res = export_lockfile(
        manifest_path=repo_root / "fleet-manifest.json",
        output_path=lock_out,
        cache_path=work_root / "no-cache.json",
        group="ops-11x",
    )
    _require(res.image_count == 8, f"Expected 8 ops-11x images, got {res.image_count}")
    doc = json.loads(lock_out.read_text(encoding="utf-8"))
    by_id = {entry["id"]: entry for entry in doc["images"]}
    expected_ids = {
        "base-ops-11x",
        "beszel-0.10.2",
        "bifrost",
        "crowdsec-1.6.8",
        "glitchtip-4.2.5",
        "ollama-0.6.5",
        "victoria-logs-1.19.0",
        "victoria-metrics-1.114.0",
    }
    _require(set(by_id.keys()) == expected_ids, f"Unexpected ops-11x ids: {sorted(by_id)}")
    _require(
        {entry["group"] for entry in doc["images"]} == {"ops-11x"},
        "Non-ops-11x group leaked into ops-11x export",
    )
    expected_digest = "sha256:8b5751ca67ca731d7453166fa0b7cbff49d5494f235ea322b2f652d86962d849"
    _require(by_id["base-ops-11x"]["tag"] == "2.1.1", "Unexpected base-ops-11x tag")
    _require(by_id["base-ops-11x"]["digest"] == expected_digest, "Unexpected base-ops-11x digest")


def _verify_full_catalog_export(work_root: Path) -> None:
    """H-03/H-04: full catalog exports 53 images (29 qa-11x + 16 third-party + 8 ops-11x)."""
    repo_root = LAB_ROOT.parent.parent
    lock_out = work_root / "full-catalog" / "fleet.lock.json"
    res = export_lockfile(
        manifest_path=repo_root / "fleet-manifest.json",
        output_path=lock_out,
        cache_path=work_root / "no-cache.json",
    )
    _require(res.image_count == 53, f"Expected 53 total images, got {res.image_count}")
    doc = json.loads(lock_out.read_text(encoding="utf-8"))
    groups = Counter(entry["group"] for entry in doc["images"])
    _require(groups["qa-11x"] == 29, f"Expected 29 qa-11x images, got {groups['qa-11x']}")
    _require(
        groups["third-party"] == 16,
        f"Expected 16 third-party images, got {groups['third-party']}",
    )
    _require(groups["ops-11x"] == 8, f"Expected 8 ops-11x images, got {groups['ops-11x']}")
    by_id = {entry["id"]: entry for entry in doc["images"]}
    api_sha = "sha256:9d521aa1f6069744e14d8a0acee731ec9367ab17103da143e3471b881be0dab0"
    web_sha = "sha256:6cd349fa9161d327cbb1b6d7b8f69047489839e9f4be5d08dcee254f43616fd8"
    poetry_sha = "sha256:b09bbe82b62367d7ac29f74ba99ec1d70e922698040c444121ccacb6613c3215"
    tofu_sha = "sha256:83c907560c762851105633bcf94ebb28cea4a70a3523c3f6c8372b7ba2c90845"
    tf_sha = "sha256:7fb28d03cf8bb93284398d5c160871993fddc46cf506896f8e9a300c7616a2bf"
    ccpp_sha = "sha256:d00a0a1dc38977ea5b472d58b1b7bab1e198d897d8d2c40c6d94f02991c7aac8"
    krn_sha = "sha256:a3336a0c3fba02fcf780897012749852a601b816830eed8ed59b5991b205a536"
    _require(by_id["qa-11x-hub-api-1.2.2"]["digest"] == api_sha, "Unexpected hub-api digest")
    _require(by_id["qa-11x-hub-web-1.2.2"]["digest"] == web_sha, "Unexpected hub-web digest")
    _require(by_id["python-poetry-3.15"]["digest"] == poetry_sha, "Unexpected poetry digest")
    _require(by_id["opentofu-1.13"]["digest"] == tofu_sha, "Unexpected opentofu digest")
    _require(by_id["terraform-1.17"]["digest"] == tf_sha, "Unexpected terraform digest")
    _require(by_id["c-cpp-15"]["digest"] == ccpp_sha, "Unexpected c-cpp-15 digest")
    _require(by_id["linux-kernel-15"]["digest"] == krn_sha, "Unexpected linux-kernel-15 digest")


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
        _verify_ops_11x_group_export(work_root)
        _verify_full_catalog_export(work_root)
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
