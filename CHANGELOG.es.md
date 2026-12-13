<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios

Todos los cambios notables en **qa-11x-fleet-sync** se documentan en este archivo (Keep a Changelog / SemVer).

## [Unreleased]

## [0.1.0] - 2026-12-13

### Agregado
- Catálogo declarativo OCI de 32 imágenes en `fleet-manifest.json` (`16` imágenes base `sinfallas/*` + `16` sidecars de terceros) con plataformas multi-arch, umbrales Trivy, patrones de prefijo corto y *runtime probes* declarativos (incluyendo bloqueo arquitectónico de `npm` en `base-node-ionic:26` y paridad ABI OpenTelemetry en `base-python-uv:3.15`).
- Motor puro en biblioteca estándar de Python 3.15 en `src/fleet_sync/` (`manifest.py`, `oci_client.py`, `contracts.py`, `rotator.py`, `lockfile.py`, `cli.py`, `__main__.py`) sin dependencias externas de runtime, `mypy --strict` y `CC <= 5`.
- Wrapper Bash Rule Zero en el host (`scripts/fleet-sync.sh`, modo `100755`) con soporte para `check`, `verify-contracts`, `rotate` y `export-lock`, cero montaje de `/var/run/docker.sock` y ejecución estricta de 1 contenedor a la vez.
- Infraestructura Docker QA efímera (`pyproject.toml`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, `.github/workflows/ci.yml` solo-lectura) y documentación bilingüe de gobernanza QA-11X.
- Pruebas unitarias offline (`tests/test_*.unit.py`, cobertura `>= 95%` en líneas y ramas) y suite BATS + `kcov` rootless (`tests/bats/test_fleet_sync.bats`, cobertura `>= 95%`).
