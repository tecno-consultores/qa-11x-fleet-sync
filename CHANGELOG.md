<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Changelog

All notable changes to **qa-11x-fleet-sync** are documented in this file (Keep a Changelog / SemVer).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Added
- Declarative 32-image OCI catalog in `fleet-manifest.json` (`16` `sinfallas/*` base images + `16` third-party sidecars) with multi-arch platforms, Trivy thresholds, short-prefix patterns, and declarative runtime probes (including `npm` architectural block in `base-node-ionic:26` and OpenTelemetry ABI parity in `base-python-uv:3.15`).
- Pure Python 3.15 standard library engine in `src/fleet_sync/` (`manifest.py`, `oci_client.py`, `contracts.py`, `rotator.py`, `lockfile.py`, `cli.py`, `__main__.py`) with zero external runtime dependencies, `mypy --strict`, and `CC <= 5`.
- Rule Zero host Bash wrapper (`scripts/fleet-sync.sh`, mode `100755`) supporting `check`, `verify-contracts`, `rotate`, and `export-lock` with zero `/var/run/docker.sock` mounting and strict 1-container-at-a-time execution.
- Ephemeral Docker QA infrastructure (`pyproject.toml`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, read-only `.github/workflows/ci.yml`) and bilingual QA-11X governance documentation.
- Offline unit tests (`tests/test_*.unit.py`, `>= 95%` line & branch coverage) and BATS + rootless `kcov` test suite (`tests/bats/test_fleet_sync.bats`, `>= 95%` coverage).
