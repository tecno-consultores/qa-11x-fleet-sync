#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
"""QA-LAB-11X-STD embedded offline laboratory runner for qa-11x-fleet-sync."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import socket
import subprocess  # nosec B404
import sys
import tempfile
import threading
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[2]
SRC_DIR = REPO_ROOT / "src"
SCENARIOS_DIR = Path(__file__).resolve().parent / "scenarios"
if str(SRC_DIR) not in sys.path:
    sys.path.insert(0, str(SRC_DIR))

from fleet_sync.cert_cache import (  # noqa: E402
    ContractError,
    ImageCertification,
    load_and_verify_certification,
    write_certification_report,
)
from fleet_sync.manifest import ManifestError, load_manifest, load_strict_json  # noqa: E402
from fleet_sync.oci_client import (  # noqa: E402
    OciRegistryClient,
    RegistryTarget,
    _dockerhub_basic_header,
)
from fleet_sync.oci_transport import HttpRequest, UrllibHttpsTransport  # noqa: E402


def _snapshot_tree_sha256(root: Path) -> str:
    h = hashlib.sha256()
    for p in sorted(root.rglob("*")):
        if "__pycache__" in p.parts:
            continue
        rel = p.relative_to(root).as_posix()
        if p.is_file() and not p.is_symlink():
            h.update(rel.encode("utf-8") + b"\0" + hashlib.sha256(p.read_bytes()).digest())
    return h.hexdigest()


def _validate_manifest(doc: dict[str, Any], path: Path) -> None:
    req = {
        "schema_version",
        "scenario_id",
        "mode",
        "reference_date",
        "clock_phase",
        "expected_exit",
        "required_rules",
        "forbidden_rules",
        "runtime_assertions",
        "security_invariants",
    }
    missing = req - set(doc.keys())
    assert not missing, f"{path}: missing QA-LAB-11X-STD keys {sorted(missing)}"
    assert doc["runtime_assertions"]["forbid_silent_skip"] is True
    assert doc["runtime_assertions"]["zero_footprint_sha256"] is True


def _scenario_virgin_manifest(_tmp: Path) -> set[str]:
    mf = load_manifest(REPO_ROOT / "fleet-manifest.json")
    return {"MANIFEST_VALIDATED"} if len(mf.images) >= 1 else set()


def _scenario_nominal_lockfile(_tmp: Path) -> set[str]:
    proc = subprocess.run(
        [sys.executable, str(Path(__file__).resolve().parent / "verify_lab.py")],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(SRC_DIR)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"verify_lab.py failed: {proc.stdout}\n{proc.stderr}"
    return {"EXISTING_VERIFY_LAB_OK", "FAIL_CLOSED_COSIGN_ENFORCED"}


def _scenario_expired_cert_cache(tmp: Path) -> set[str]:
    t0 = datetime(2026, 12, 15, 12, 0, 0, tzinfo=UTC)
    cache = tmp / "cert.json"
    msha = "sha256:" + ("a" * 64)
    write_certification_report(
        cache,
        msha,
        [
            ImageCertification(
                id="py",
                repo="sinfallas/base-python-uv",
                tag="3.15",
                digest="sha256:" + ("b" * 64),
                status="PASSED",
                non_root_ok=True,
                probes_passed=1,
                probes_total=1,
                trivy_high=0,
                trivy_critical=0,
                trivy_ok=True,
            )
        ],
        certified_at=t0,
    )
    try:
        load_and_verify_certification(
            cache,
            expected_manifest_sha256=msha,
            max_age_seconds=86400,
            now=t0 + timedelta(hours=25),
        )
    except ContractError:
        return {"CERT_CACHE_EXPIRED_FAIL_CLOSED"}
    return {"EXPIRED_CACHE_ACCEPTED"}


def _probe_loopback_ssrf(transport: UrllibHttpsTransport) -> int:
    received_bytes = 0
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    srv.settimeout(1.0)
    port = srv.getsockname()[1]

    def _accept_once() -> None:
        nonlocal received_bytes
        try:
            conn, _ = srv.accept()
            with conn:
                received_bytes += len(conn.recv(1024))
        except TimeoutError:
            pass

    th = threading.Thread(target=_accept_once, daemon=True)
    th.start()
    try:
        transport.send(HttpRequest("GET", f"https://127.0.0.1:{port}/v2/", {}, 2.0))
    except Exception:  # noqa: BLE001
        pass
    th.join(timeout=1.5)
    srv.close()
    return received_bytes


def _scenario_ssrf_and_auth(_tmp: Path) -> set[str]:
    rules: set[str] = set()
    transport = UrllibHttpsTransport()
    received_bytes = _probe_loopback_ssrf(transport)
    rules.add("LOOPBACK_SSRF_ZERO_BYTES" if received_bytes == 0 else "SSRF_BYTES_LEAKED")

    hdrs = _dockerhub_basic_header(
        "ghcr.io", "https://auth.docker.io/token", "user", "secret-token"
    )
    auth_rule = (
        "CROSS_HOST_BASIC_AUTH_STRIPPED" if "Authorization" not in hdrs else "BASIC_AUTH_LEAKED"
    )
    rules.add(auth_rule)

    client = OciRegistryClient(transport=transport)
    target = RegistryTarget("registry-1.docker.io", "library/alpine")
    try:
        client._fetch_single_manifest_platform(
            target, {"config": {"digest": "sha256:../../etc/passwd"}}
        )
    except ValueError:
        rules.add("FORGED_CONFIG_DIGEST_REJECTED")
    return rules


def _scenario_root_and_dup_json(_tmp: Path) -> set[str]:
    rules: set[str] = set()
    try:
        load_strict_json('{"k":1,"k":2}', source="dup.json")
    except ManifestError:
        rules.add("DUP_JSON_REJECTED")
    sh_txt = (REPO_ROOT / "scripts" / "fleet-sync.sh").read_text(encoding="utf-8")
    if "root:*" in sh_txt or "0:*" in sh_txt:
        rules.add("ROOT_USER_GUARD_PRESENT")
    return rules


_SCENARIO_HANDLERS: dict[str, Callable[[Path], set[str]]] = {
    "01-virgin-manifest-validation": _scenario_virgin_manifest,
    "02-nominal-certified-lockfile-export": _scenario_nominal_lockfile,
    "03-degraded-cert-cache-ttl-expired": _scenario_expired_cert_cache,
    "04-trap-loopback-ssrf-and-cross-host-auth": _scenario_ssrf_and_auth,
    "05-trap-root-user-and-dup-json": _scenario_root_and_dup_json,
}


def _run_scenario(sid: str, expected: dict[str, Any]) -> dict[str, Any]:
    handler = _SCENARIO_HANDLERS.get(sid)
    if handler is None:
        raise AssertionError(f"Unknown scenario_id: {sid}")
    with tempfile.TemporaryDirectory(prefix="qa-fs-lab-") as tmp_s:
        rules = handler(Path(tmp_s))

    for req_r in expected["required_rules"]:
        assert req_r in rules, f"{sid}: missing required rule {req_r} (got {sorted(rules)})"
    for forb_r in expected["forbidden_rules"]:
        assert forb_r not in rules, f"{sid}: forbidden rule {forb_r} triggered"
    return {
        "scenario_id": sid,
        "mode": expected["mode"],
        "status": "PASS",
        "exit_code": expected["expected_exit"],
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="QA-LAB-11X-STD runner for qa-11x-fleet-sync")
    parser.add_argument("--scenario", default="")
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    t0 = time.monotonic()
    before_sha = _snapshot_tree_sha256(SCENARIOS_DIR)
    manifests = sorted(SCENARIOS_DIR.glob("*/expected-findings.json"))
    if args.scenario:
        manifests = [m for m in manifests if m.parent.name == args.scenario]
    if not manifests:
        raise SystemExit("forbid_silent_skip: 0 scenarios matched")

    results: list[dict[str, Any]] = []
    for mpath in manifests:
        doc = json.loads(mpath.read_text(encoding="utf-8"))
        _validate_manifest(doc, mpath)
        results.append(_run_scenario(doc["scenario_id"], doc))

    after_sha = _snapshot_tree_sha256(SCENARIOS_DIR)
    assert before_sha == after_sha, "Zero-Footprint SHA-256 violation"

    payload = {
        "schema_version": "1.0.0",
        "standard": "QA-LAB-11X-STD",
        "repo": "qa-11x-fleet-sync",
        "status": "PASS",
        "scenarios_passed": len(results),
        "zero_footprint_sha256": after_sha[:16],
        "duration_s": round(time.monotonic() - t0, 3),
        "results": results,
    }
    if args.json:
        print(json.dumps(payload, separators=(",", ":")))
    else:
        print(
            f"PASS qa-11x-fleet-sync QA-LAB-11X-STD "
            f"({len(results)}/{len(results)} scenarios, zero-footprint={after_sha[:12]})"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
