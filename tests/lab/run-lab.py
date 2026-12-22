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


def _run_scenario(sid: str, expected: dict[str, Any]) -> dict[str, Any]:
    rules: set[str] = set()
    with tempfile.TemporaryDirectory(prefix="qa-fs-lab-") as tmp_s:
        tmp = Path(tmp_s)
        if sid == "01-virgin-manifest-validation":
            mf = load_manifest(REPO_ROOT / "fleet-manifest.json")
            if len(mf.images) >= 1:
                rules.add("MANIFEST_VALIDATED")
        elif sid == "02-nominal-certified-lockfile-export":
            proc = subprocess.run(
                [sys.executable, str(Path(__file__).resolve().parent / "verify_lab.py")],
                cwd=str(REPO_ROOT),
                env={**os.environ, "PYTHONPATH": str(SRC_DIR)},
                capture_output=True,
                text=True,
                check=False,
            )
            assert proc.returncode == 0, f"verify_lab.py failed: {proc.stdout}\n{proc.stderr}"
            rules.add("EXISTING_VERIFY_LAB_OK")
            rules.add("FAIL_CLOSED_COSIGN_ENFORCED")
        elif sid == "03-degraded-cert-cache-ttl-expired":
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
                load_and_verify_certification(cache, expected_manifest_sha256=msha, max_age_seconds=86400, now=t0 + timedelta(hours=25))
                rules.add("EXPIRED_CACHE_ACCEPTED")
            except ContractError:
                rules.add("CERT_CACHE_EXPIRED_FAIL_CLOSED")
        elif sid == "04-trap-loopback-ssrf-and-cross-host-auth":
            # Real 127.0.0.1 loopback socket trap asserting strictly 0 bytes received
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
            transport = UrllibHttpsTransport()
            try:
                transport.send(HttpRequest("GET", f"https://127.0.0.1:{port}/v2/", {}, 2.0))
            except Exception:
                pass
            th.join(timeout=1.5)
            srv.close()
            if received_bytes == 0:
                rules.add("LOOPBACK_SSRF_ZERO_BYTES")
            else:
                rules.add("SSRF_BYTES_LEAKED")

            hdrs = _dockerhub_basic_header(
                "ghcr.io", "https://auth.docker.io/token", "user", "secret-token"
            )
            if "Authorization" not in hdrs:
                rules.add("CROSS_HOST_BASIC_AUTH_STRIPPED")
            else:
                rules.add("BASIC_AUTH_LEAKED")

            client = OciRegistryClient(transport=transport)
            target = RegistryTarget("registry-1.docker.io", "library/alpine")
            try:
                client._fetch_single_manifest_platform(
                    target, {"config": {"digest": "sha256:../../etc/passwd"}}
                )
            except ValueError:
                rules.add("FORGED_CONFIG_DIGEST_REJECTED")
        elif sid == "05-trap-root-user-and-dup-json":
            try:
                load_strict_json('{"k":1,"k":2}', source="dup.json")
            except ManifestError:
                rules.add("DUP_JSON_REJECTED")
            sh_txt = (REPO_ROOT / "scripts" / "fleet-sync.sh").read_text(encoding="utf-8")
            if "root:*" in sh_txt or "0:*" in sh_txt:
                rules.add("ROOT_USER_GUARD_PRESENT")
        else:
            raise AssertionError(f"Unknown scenario_id: {sid}")

    for req_r in expected["required_rules"]:
        assert req_r in rules, f"{sid}: missing required rule {req_r} (got {sorted(rules)})"
    for forb_r in expected["forbidden_rules"]:
        assert forb_r not in rules, f"{sid}: forbidden rule {forb_r} triggered"
    return {"scenario_id": sid, "mode": expected["mode"], "status": "PASS", "exit_code": expected["expected_exit"]}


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
        print(f"PASS qa-11x-fleet-sync QA-LAB-11X-STD ({len(results)}/{len(results)} scenarios, zero-footprint={after_sha[:12]})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
