<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Feature Spec: v1.2.0 — Offline Trivy Cache/Tarball, `audit-sources`, `--include-matrix`, `--strict` & `--report-md`

- **Spec-ID:** SPEC-FLEET-V120-OFFLINE-AUDIT
- **Status:** APPROVED
- **Origin:** FORWARD
- **Scope:** `src/fleet_sync/source_audit.py`, `src/fleet_sync/reporting.py`, `src/fleet_sync/cli.py`, `scripts/fleet-sync.sh`, `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`, `tests/test_v120_source_audit_and_reports.unit.py`, `tests/bats/test_fleet_sync.bats`
- **Updated:** 2026-12-24

---

## 1. Requirements (EARS)

- **REQ-001** `[MUST]` (`Optional` + `Unwanted`): WHERE `--trivy-cache-dir <dir>`, `--offline-trivy-db`, or `--image-tarball <tar>` are passed to `scripts/fleet-sync.sh verify-contracts`, THE SYSTEM SHALL mount the Trivy cache (read-only when `--offline-trivy-db` is set, verifying `db/trivy.db` exists beforehand), execute Trivy with `--network none --read-only --skip-db-update --offline-scan`, and scan local tarballs mounted `:ro` via `--input /in/image.tar` without invoking `docker pull`; IF `db/trivy.db` is missing or any path is a symlink (`SEC-PATH-01`) THEN execution SHALL fail closed (`rc = 1`).
- **REQ-002** `[MUST]` (`Event-driven` + `Unwanted`): WHEN `fleet-sync audit-sources --docker-qa-dir <path> [--include-matrix] [--json]` is executed, THE SYSTEM SHALL cross-check `fleet-manifest.json` against local `docker-bake.hcl` and `buildqa.sh` under `SEC-PATH-01`, reporting missing `source_dir` entries, orphan build dirs, broken `buildqa.sh` refs, and (with `--include-matrix`) secondary LTS version matrices in compact ANSI-free JSON (`<= 2 KB` PASS / `<= 8 KB` FAIL); IF `--docker-qa-dir` is absent or contains symlinks THEN execution SHALL fail closed (`rc = 1`).
- **REQ-003** `[MUST]` (`Optional` + `Unwanted`): WHERE `--strict` and/or `--report-md <path>` are passed to `rotate`, THE SYSTEM SHALL return exit code `10` when pending drift exists in `--dry-run --strict` mode and atomically write a secret-redacted (`SEC-06`) Markdown summary under `SEC-PATH-01`; IF `--report-md` traverses `..` or symlinks THEN execution SHALL fail closed (`rc = 1`).
- **REQ-004** `[MUST]` (`Ubiquitous` + `Unwanted`): THE SYSTEM SHALL preserve `fleet.lock.json` `"1.0"` intact, pure Python 3.15 stdlib (`dependencies = []`), `0` `docker.sock`, `CC <= 5`, Radon Grade A, `mypy --strict`, `>= 95%` Pytest and `kcov` BATS coverage, Launchpad `MANIFEST.json` parity, and Zero-Footprint `qa-lab`; IF any invariant regresses THEN certification SHALL fail closed.

---

## 2. Out of Scope (Anti-YAGNI)

- Private GHCR/MCR registry authentication, online OCI 1.1 Referrers API, or PyPI distribution.

---

## 3. Conformance Matrix

| REQ-ID | Priority | Status | Implementation | Verification Test | Notes |
| :--- | :---: | :---: | :--- | :--- | :--- |
| REQ-001 | MUST | PASS | `scripts/fleet-sync.sh:L187`, `scripts/fleet-sync.sh:L272` | `tests/bats/test_fleet_sync.bats:L368` | Persistent/offline Trivy DB cache (`db/trivy.db` fail-closed) and `:ro` tarball scanning |
| REQ-002 | MUST | PASS | `src/fleet_sync/source_audit.py:L1`, `src/fleet_sync/cli.py:L285` | `tests/test_v120_source_audit_and_reports.unit.py:L46`, `tests/bats/test_fleet_sync.bats:L414` | `audit-sources` + `--include-matrix` with `SEC-PATH-01` and compact `--json` |
| REQ-003 | MUST | PASS | `src/fleet_sync/reporting.py:L1`, `src/fleet_sync/cli.py:L264` | `tests/test_v120_source_audit_and_reports.unit.py:L149`, `tests/bats/test_fleet_sync.bats:L405` | `rotate --dry-run --strict` (exit `10`) and atomic `SEC-PATH-01`/`SEC-06` `--report-md` |
| REQ-004 | MUST | PASS | `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json:L120` | `tests/lab/run-lab.py:L1` | Pure stdlib, `CC <= 5`, `mypy --strict`, >=95% Pytest & kcov, `MANIFEST.json` parity |
