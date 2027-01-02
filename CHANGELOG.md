<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

All notable changes to **qa-11x-fleet-sync** are documented in this file (Keep a Changelog / SemVer).

## [Unreleased]

## [1.4.0] - 2027-01-02

### Added
- **Multi-Arch `base-c-cpp` & `base-linux-kernel` Base Images (`fleet-manifest.json`, `tests/test_manifest.unit.py`, `tests/test_cli.unit.py`, `tests/lab/verify_lab.py`, `README.{md,es.md}`, `TESTING.{md,es.md}`, `llms.txt`):** Registered `c-cpp-{15,14,13}` (`sinfallas/base-c-cpp:{15,14,13}`, `source_dir: base-c-cpp`) and `linux-kernel-{15,14,13}` (`sinfallas/base-linux-kernel:{15,14,13}`, `source_dir: base-linux-kernel`) as multi-arch (`linux/amd64`, `linux/arm64`), non-root, Trivy `0 HIGH / 0 CRITICAL` entries in group `qa-11x` (`47 → 53` total catalog images: `29` `qa-11x` + `16` `third-party` + `8` `ops-11x`) with verified SHA-256 digests and declarative runtime probes (`gcc`, `clang`, `clang-tidy`, `cppcheck`, `lizard`, `gcovr`, `mull-runner-*`, `sparse`, `smatch`, `spatch`, `pahole`).
- **Hardening & Release Packaging (`1.4.0-1`):** Carries forward the atomic `0o644`/`0o600` writes, offline `--image-tarball` mode, `QA11X_COSIGN_BIN` guard + timeouts + redaction, transient OCI HTTP retries (`429/502/503/504`), symlink guards, and updated Launchpad.net `MANIFEST.json` (`1.4.0-1`).

## [1.3.1] - 2026-12-31

### Changed
- **Multi-Arch `base-ops-11x:2.1.1` Digest Rotation & Ansible Removal (`fleet-manifest.json`, `tests/test_manifest.unit.py`, `tests/lab/verify_lab.py`):** Rotated `base-ops-11x` (`sinfallas/base-ops-11x`) from `1.0.1` (`linux/amd64`-only, with Ansible) to multi-arch `2.1.1@sha256:8b5751ca67ca731d7453166fa0b7cbff49d5494f235ea322b2f652d86962d849` (`linux/amd64` + `linux/arm64`, `0 HIGH / 0 CRITICAL` Trivy, N-1 rollback `2.1.0@sha256:c093b7dc...`) and aligned its `15` runtime probes with canonical `ops-11x` (removing `ansible-playbook`/`ansible-lint` and adding `ops-11x version --json >/dev/null`).

## [1.3.0] - 2026-12-25

### Added
- **IaC Base Images (`fleet-manifest.json`, `tests/test_manifest.unit.py`):** Registered `opentofu-1.13` (`sinfallas/base-opentofu:1.13@sha256:83c90756...`, `source_dir: opentofu-all-in-one`) and `terraform-1.17` (`sinfallas/base-terraform:1.17@sha256:7fb28d03...`, `source_dir: terraform-all-in-one`) as multi-arch (`linux/amd64`, `linux/arm64`), non-root (`10001:10001`), Trivy `0 HIGH / 0 CRITICAL` images in group `qa-11x` (`47` total images, `23` `qa-11x` + `16` `third-party` + `8` `ops-11x`).

### Changed
- **Shared Graphify AST Builder Sync (`scripts/actualizar-grafos-graphify.sh`):** Synced canonical AST builder with `qa-testing-blueprints` (`*.astro`/`*.razor`/`*.cshtml` freshness tracking and `.astro`/`.react-router`/`.tanstack` cache exclusions); `47` fleet images unchanged (`0` new Docker images for Level-1 frameworks and First-Class Kotlin JVM).
- **OpenGrep SAST HCL Digest Rotation (`fleet-manifest.json`):** Rotated `sast-opengrep` (`sinfallas/base-sast-opengrep:2.2.0`) to live multi-arch digest `sha256:759284e4b46faf12393d8308d470a32a73894bb957571e11a2992646f5608449` (`42` offline OWASP/ASVS rules across `11` packs incl. Terraform/OpenTofu HCL, Trivy `0 HIGH / 0 CRITICAL` on `amd64` and `arm64`).

## [1.2.0] - 2026-12-24

### Added
- **Offline Trivy Cache/Tarball, `audit-sources`, `--include-matrix`, `--strict` & `--report-md` (`SPEC-FLEET-V120-OFFLINE-AUDIT`, `src/fleet_sync/{source_audit,reporting,cli}.py`, `scripts/fleet-sync.sh`, `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`, `tests/`):**
  - Added `--trivy-cache-dir <dir>`, `--offline-trivy-db` (fail-closed `db/trivy.db` check + `:ro` mount + `--network none --read-only --skip-db-update --offline-scan`), and `--image-tarball <tar>` (`:ro` mount + `--input /in/image.tar` without `docker pull`) to `scripts/fleet-sync.sh verify-contracts`.
  - Added `audit-sources --docker-qa-dir <path> [--include-matrix] [--json]` (`src/fleet_sync/source_audit.py`) to cross-check `fleet-manifest.json` against local `docker-bake.hcl` targets, secondary LTS matrices, and `buildqa.sh` paths under `SEC-PATH-01`.
  - Added `--strict` (exit code `10` on pending dry-run drift) and atomic `SEC-PATH-01`/`SEC-06` `--report-md <path>` summaries (`src/fleet_sync/reporting.py`) to `rotate`, and registered both new modules in `MANIFEST.json`.

## [1.1.3] - 2026-12-24

### Changed
- **Hub `1.2.2` Multi-Arch Digest Sync & Roadmap Parity (`fleet-manifest.json`, `ROADMAP.{md,es.md}`, `tests/`):** Rotated `sinfallas/qa-11x-hub-api:1.2.2@sha256:9d521aa1...` and `sinfallas/qa-11x-hub-web:1.2.2@sha256:6cd349fa...` to live Docker Hub multi-arch digests, updated Launchpad `MANIFEST.json` to `1.1.3-1`, and synchronized `ROADMAP.{md,es.md}` (`45` images, offline Cosign shipped in `v1.1.0`).

### Fixed
- **CI Lint & BATS Coverage (`tests/lab/run-lab.py`, `Makefile`):** Refactored `_run_scenario` into a table-driven dispatcher (`CC <= 5`, all lines `<= 100` chars) to pass Ruff + `mypy --strict`, and excluded the shared dev AST builder `scripts/actualizar-grafos-graphify.sh` from `qa-bats` `kcov` denominator (`99.39%` coverage on `scripts/fleet-sync.sh`).

## [1.1.2] - 2026-12-22

### Security, Temporal Tests & Laboratory (2026-12-22 Audit Remediation)
- **OCI Auth Host-Binding & Non-Root Guard (`CON-04`, `CON-18`):** Restricted Docker Hub Basic Auth strictly to Docker Hub target hosts, keyed token cache by `(target_host, ...)`, validated `config.digest` via regex in `oci_client.py`, enforced `root:*` user checks + trap fixes in `scripts/fleet-sync.sh`, and enforced fail-closed Cosign in `tests/lab/verify_lab.py`.
- **L08, Governance & `QA-LAB-11X-STD`:** Expanded `[tool.mutmut]` scope, added 3-phase TTL & atomic concurrency tests (`test_ola2b_rotator_and_ttl.unit.py`), `.agents/boundaries.json`, `scripts/actualizar-grafos-graphify.sh`, and 5-scenario `QA-LAB-11X-STD` runner (`tests/lab/run-lab.py --json`, including real `127.0.0.1` loopback 0-byte SSRF trap).

### Documentation & Packaging
- **Live Launchpad.net PPA (`ppa:sinfallas/stuff`):** Documented live signed `.deb` installation (`qa-11x-fleet-sync` for Ubuntu 24.04 LTS `noble` and Ubuntu 26.04 LTS `resolute`) in `README.{md,es.md}` and added `ubuntu-26.04` to `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`.

## [1.1.1] - 2026-12-18

### Added & Changed
- **Hub `1.2.1` Multi-Arch Digest Sync & Launchpad Symlink Manifest:** Rotated `qa-11x-hub-api:1.2.1@sha256:0954bfa0...` and `qa-11x-hub-web:1.2.1@sha256:1c72f745...` in `fleet-manifest.json`, and updated `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json` with `/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh` + `/usr/bin/qa-11x-fleet-sync` symlink metadata.
- **Wave 5.5 Stabilization (`v1.2.1`, `C-01`, `H-03`, `H-05`, `H-07`, `M-05`, `M-07`):**
  - Registered `"group": "ops-11x"` (`7` real upstream OCI digests for `ops-11x`) and synced `qa-11x-hub` `1.2.0` + `base-python-poetry:3.15` (`C-01`, `H-03`).
  - Migrated Debian distribution to verified Launchpad.net payloads (`packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`, `0` `.deb` builders) (`H-05`), hardened `oci_transport.py` with Pre-DNS `_PinnedHTTPSConnection`, redirect revalidation & `MAX_BYTES` (`H-07`), purged nested `graphify-out/graphify-out/`, upgraded `architecture/qa-11x-fleet-sync.calm.json` to `QA-11X v3.23`, and rebuilt Graphify AST (`810` nodes / `0` violations).
- **Mandate #5 — Strict AI Token Economy (`QA-AI-TOKEN-ECON-01`, `src/fleet_sync/cli.py`, `tests/lab/verify_lab.py`, `tests/test_cli.unit.py`):**
  - Switched CLI `--json` stdout to compact minified, ANSI-free output (`PASS <= 2 KB`) with bounded list truncation (`--limit` default `20`, `--full` opt-in, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`) and compact JSON errors while keeping on-disk `fleet.lock.json` and sidecars `100%` unchanged.
  - Added automated offline `QA-AI-TOKEN-ECON-01` assertions (`PASS <= 2 KB`, massive `FAIL <= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) to `tests/lab/verify_lab.py`.

## [1.1.0] - 2026-12-16

### Added
- **Wave 5 Steps 17–19 (`5.1`/`5.2`/`5.3`, M49) — 36-Image Fleet Catalog (`sinfallas/base-sast-opengrep:2.2.0`) & Offline Asymmetric Cosign v3 (`src/fleet_sync/cosign.py`, `src/fleet_sync/{cli,lockfile}.py`, `scripts/fleet-sync.sh`):**
  - Registered the 36th catalog entry `sast-opengrep` (`sinfallas/base-sast-opengrep:2.2.0@sha256:25f086e7...`, `"group": "qa-11x"`, `"source_dir": "base-sast-opengrep"`, `5` offline runtime probes) and rotated `python-uv-3.15` to `@sha256:b7b2fe03...` (`13` probes incl. `squawk v2.75.0`, `cosign v3.1.6`, `zizmor v1.33.1`), both live-certified via `verify-contracts` (`non_root_ok: true`, `trivy_high: 0`, `trivy_critical: 0`).
  - Added pure Python 3.15 stdlib offline Cosign v3 detached sidecar signing (`export-lock --cosign-key <pem>` emitting `dist/fleet.lock.json.cosign.bundle` with `I1` zero mutation on `fleet.lock.json` and `QA-COSIGN-KEY-IN-REPO` in-repo private key rejection), offline verification (`verify-lock --lockfile <path> [--cosign-pub <pem>] [--require-cosign]`), and read-only OCI image signature verification (`verify-cosign --pub <pem>` enforcing `@sha256:` pinning with zero Docker socket / push).
  - Enhanced CLI `--help` with concrete examples & exit codes (`QA-CLI-DUAL-UX-01`) and co-evolved Pytest (`98/98`, `99.53%` branch cov, `cosign.py` `100%`), BATS/kcov (`11/11`), and `tests/lab/verify_lab.py` (`0.44s` Zero-Footprint).

## [1.0.0] - 2026-12-15

### Added
- Registered the real multi-arch (`linux/amd64`, `linux/arm64`) Docker Hub digests of `sinfallas/qa-11x-hub-api:1.0.0` (`sha256:77123579...`) and `sinfallas/qa-11x-hub-web:1.0.0` (`sha256:6c09185c...`) in `fleet-manifest.json` (`35` images total: `19` `qa-11x` + `16` `third-party`).
- Deterministic `.sha256` sidecar (`fleet.lock.json.sha256` in `sha256sum -c` format) and optional keyed HMAC-SHA256 attestation sidecar (`fleet.lock.json.hmac`, mode `0600`, controlled by `FLEET_SIGNING_KEY` env var) emitted atomically during `export-lock`, plus fail-closed `verify_lockfile_sidecars(...)` verifier.
- Optional keyed HMAC-SHA256 sealing (`hmac_sha256`) for `fleet-certification.json` in `src/fleet_sync/cert_cache.py`, automatically recomputed across `R2` `reanchor_certification_manifest(...)` and verified fail-closed via `hmac.compare_digest` (pure Python 3.15 stdlib, `dependencies = []`, `CC <= 5`).
- Local Rule Zero Debian/Ubuntu packaging target `make build-deb` (`packaging/deb/control.in`, `Architecture: all`, `/usr/bin/qa-11x-fleet-sync` → `/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh`, `dist/qa-11x-fleet-sync_1.0.0_all.deb` + `dist/SHA256SUMS` + offline `.deb` extraction smoke test).
- Opt-in local post-build hook snippet [`docs/buildqa-hook.sh.example`](docs/buildqa-hook.sh.example) running `check --group qa-11x` + `verify-contracts --group qa-11x` locally under `QA-GIT-GATE-01`.

### Changed
- Forwarded optional `FLEET_SIGNING_KEY` by env var name (`-e FLEET_SIGNING_KEY`, never exposing values in `argv`) inside `scripts/fleet-sync.sh` (`100755`, `99.20%` `kcov` coverage).
- Graduated Milestones 1–3 (`v0.2.0–v1.0.0`) to `1.0.0` across `pyproject.toml`, `src/fleet_sync/__init__.py`, `architecture/qa-11x-fleet-sync.calm.json`, and bilingual documentation (`96/96` Pytest `99.47%` cov, `82.51%` `mutmut` MSI, `make qa-lab` Zero-Footprint).

## [0.2.0] - 2026-12-14

### Added
- Approved EARS feature specification ([`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`](docs/specs/features/v020-fleet-lock-and-enterprise.spec.md)) and valid FINOS CALM `1.2` architecture model ([`architecture/qa-11x-fleet-sync.calm.json`](architecture/qa-11x-fleet-sync.calm.json)).
- Embedded offline laboratory under `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, adversarial `mutants/`, `verify_lab.py`) wired to `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint).
- Dedicated `tests/test___main__.unit.py` covering `python3 -m fleet_sync` and offline mutation gate `make qa-mutation` (`mutmut >= 80%` MSI).
- Atomic `reanchor_certification_manifest(...)` and XDG default cache resolver `resolve_default_cert_cache()` (`${FLEET_SYNC_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/qa-11x-fleet-sync}/fleet-certification.json`) plus backwards-compatible `--cert-cache` CLI alias.
- Bilingual community governance files ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) and [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).
- Bilingual Living Roadmap ([`ROADMAP.md`](ROADMAP.md) and [`ROADMAP.es.md`](ROADMAP.es.md)) tracking milestones from `v0.2.0` through `v1.0.0`.
- First-party vs third-party catalog grouping (`"group": "qa-11x" | "third-party"`), `"source_dir"` provenance linking every `qa-11x` image to its `docker-qa/` repository, and `--group` filtering across `check`, `plan-contracts`, `verify-contracts`, and `export-lock`.

### Changed
- Fixed `R2` post-`rotate --apply` certification invalidation: `rotator.py` atomically re-anchors `manifest_sha256` inside `fleet-certification.json` (mode `0600`) when updating `fleet-manifest.json`, preserving `certified: true` and `certified_at` in immediate `export-lock` (`dist/fleet.lock.json` `schema_version: "1.0"`).
- Upgraded `scripts/fleet-sync.sh` (`100755`, zero `docker.sock`) to resolve dual-mode Git-clone / `.deb` roots via `readlink -f`, default to the XDG cache directory (`:rw` on `verify-contracts` and `rotate --apply`, `:ro` on `rotate --dry-run` and `export-lock`), and support external writable `--manifest` paths alongside `/app:ro`.
- Upgraded `.qa-11x.json` to `tier: "enterprise"` (`schemaVersion: 3`, `roadmapPolicy: "living"`) and synchronized bilingual `README.{md,es.md}` / `TESTING.{md,es.md}` with the standalone usage callout and unified `10`-repo `tecno-consultores/*` Ecosystem table.
- Aligned `fleet-manifest.json` with the 12 active `docker-qa` source repositories (`17` `qa-11x` entries including `sinfallas/flutter-debug:3.50` and `sinfallas/flutter-builder:latest`, retiring `sinfallas/base-python-poetry:3.15`) plus `16` `third-party` sidecars (`33` entries total).

### Security
- Hardened `src/fleet_sync/oci_client.py` (pure Python 3.15 stdlib, `CC <= 5`, `mypy --strict`): `_HttpsOnlyRedirectHandler` strips `Authorization` headers on cross-host/cross-port HTTPS redirects and `validate_auth_realm_url` rejects non-HTTPS, `localhost`/`*.localhost`, and private, loopback, link-local, multicast, reserved, unspecified, and IPv4-mapped private IP literals (`RFC1918`, `127.0.0.0/8`, `::1`, `169.254.169.254`, `fc00::/7`, `fe80::/10`) on `WWW-Authenticate` `realm` URLs.
- Hardened `src/fleet_sync/rotator.py` to pass `-c safe.directory=<resolved_repo_root>` to `git ls-files -z` (`shell=False`) and fail closed on Git errors or `SEC-PATH-01` path escapes instead of falling back silently to untracked walks.

## [0.1.0] - 2026-12-13

### Added
- Declarative 32-image OCI catalog in `fleet-manifest.json` (`16` `sinfallas/*` base images + `16` third-party sidecars) with multi-arch platforms, Trivy thresholds, short-prefix patterns, and declarative runtime probes (including `npm` architectural block in `base-node-ionic:26` and OpenTelemetry ABI parity in `base-python-uv:3.15`).
- Pure Python 3.15 standard library engine in `src/fleet_sync/` (`manifest.py`, `oci_client.py`, `contracts.py`, `rotator.py`, `lockfile.py`, `cli.py`, `__main__.py`) with zero external runtime dependencies, `mypy --strict`, and `CC <= 5`.
- Rule Zero host Bash wrapper (`scripts/fleet-sync.sh`, mode `100755`) supporting `check`, `verify-contracts`, `rotate`, and `export-lock` with zero `/var/run/docker.sock` mounting and strict 1-container-at-a-time execution.
- Ephemeral Docker QA infrastructure (`pyproject.toml`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, read-only `.github/workflows/ci.yml`) and bilingual QA-11X governance documentation.
- Offline unit tests (`tests/test_*.unit.py`, `>= 95%` line & branch coverage) and BATS + rootless `kcov` test suite (`tests/bats/test_fleet_sync.bats`, `>= 95%` coverage).
