<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# Registro de Cambios

Todos los cambios notables en **qa-11x-fleet-sync** se documentan en este archivo (Keep a Changelog / SemVer).

## [Unreleased]

## [1.4.0] - 2027-01-02

### Añadido
- **Imágenes Base Multi-Arch `base-c-cpp` y `base-linux-kernel` (`fleet-manifest.json`, `tests/test_manifest.unit.py`, `tests/test_cli.unit.py`, `tests/lab/verify_lab.py`, `README.{md,es.md}`, `TESTING.{md,es.md}`, `llms.txt`):** Registradas `c-cpp-{15,14,13}` (`sinfallas/base-c-cpp:{15,14,13}`, `source_dir: base-c-cpp`) y `linux-kernel-{15,14,13}` (`sinfallas/base-linux-kernel:{15,14,13}`, `source_dir: base-linux-kernel`) como entradas multi-arch (`linux/amd64`, `linux/arm64`), no-root y Trivy `0 HIGH / 0 CRITICAL` en el grupo `qa-11x` (`47 → 53` imágenes totales en catálogo: `29` `qa-11x` + `16` `third-party` + `8` `ops-11x`) con digests SHA-256 verificados y sondas de runtime declarativas (`gcc`, `clang`, `clang-tidy`, `cppcheck`, `lizard`, `gcovr`, `mull-runner-*`, `sparse`, `smatch`, `spatch`, `pahole`).
- **Endurecimiento y Empaquetado de Release (`1.4.0-1`):** Incorpora escrituras atómicas `0o644`/`0o600`, modo offline `--image-tarball`, guarda `QA11X_COSIGN_BIN` + timeouts + redacción, reintentos OCI HTTP transitorios (`429/502/503/504`), guardas anti-symlink y `MANIFEST.json` de Launchpad.net actualizado (`1.4.0-1`).

## [1.3.1] - 2026-12-31

### Cambiado
- **Rotación Multi-Arch `base-ops-11x:2.1.1` y Retiro de Ansible (`fleet-manifest.json`, `tests/test_manifest.unit.py`, `tests/lab/verify_lab.py`):** Rotada la entrada `base-ops-11x` (`sinfallas/base-ops-11x`) de `1.0.1` (solo `linux/amd64`, con Ansible) a la imagen multi-arch `2.1.1@sha256:8b5751ca67ca731d7453166fa0b7cbff49d5494f235ea322b2f652d86962d849` (`linux/amd64` + `linux/arm64`, Trivy `0 HIGH / 0 CRITICAL`, rollback N-1 `2.1.0@sha256:c093b7dc...`) y alineadas sus `15` sondas de runtime con `ops-11x` canónico (retirando `ansible-playbook`/`ansible-lint` y añadiendo `ops-11x version --json >/dev/null`).

## [1.3.0] - 2026-12-25

### Añadido
- **Imágenes Base IaC (`fleet-manifest.json`, `tests/test_manifest.unit.py`):** Registradas `opentofu-1.13` (`sinfallas/base-opentofu:1.13@sha256:83c90756...`, `source_dir: opentofu-all-in-one`) y `terraform-1.17` (`sinfallas/base-terraform:1.17@sha256:7fb28d03...`, `source_dir: terraform-all-in-one`) como imágenes multi-arch (`linux/amd64`, `linux/arm64`), no-root (`10001:10001`) y Trivy `0 HIGH / 0 CRITICAL` en el grupo `qa-11x` (`47` imágenes totales, `23` `qa-11x` + `16` `third-party` + `8` `ops-11x`).

### Cambiado
- **Sincronización del Constructor AST Graphify (`scripts/actualizar-grafos-graphify.sh`):** Sincronizado el constructor AST canónico con `qa-testing-blueprints` (detección de cambios en `*.astro`/`*.razor`/`*.cshtml` y exclusión de cachés `.astro`/`.react-router`/`.tanstack`); sin cambios en las `47` imágenes de flota (`0` imágenes Docker nuevas para frameworks Nivel 1 y Kotlin JVM).
- **Rotación de Digest OpenGrep SAST HCL (`fleet-manifest.json`):** Rotado `sast-opengrep` (`sinfallas/base-sast-opengrep:2.2.0`) al digest multi-arch en vivo `sha256:759284e4b46faf12393d8308d470a32a73894bb957571e11a2992646f5608449` (`42` reglas OWASP/ASVS offline en `11` paquetes incl. HCL de Terraform/OpenTofu, Trivy `0 HIGH / 0 CRITICAL` en `amd64` y `arm64`).

## [1.2.0] - 2026-12-24

### Añadido
- **Caché/Tarball Trivy Offline, `audit-sources`, `--include-matrix`, `--strict` y `--report-md` (`SPEC-FLEET-V120-OFFLINE-AUDIT`, `src/fleet_sync/{source_audit,reporting,cli}.py`, `scripts/fleet-sync.sh`, `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`, `tests/`):**
  - Añadidos `--trivy-cache-dir <dir>`, `--offline-trivy-db` (verificación fail-closed de `db/trivy.db` + montaje `:ro` + `--network none --read-only --skip-db-update --offline-scan`) y `--image-tarball <tar>` (montaje `:ro` + `--input /in/image.tar` sin `docker pull`) en `scripts/fleet-sync.sh verify-contracts`.
  - Añadido `audit-sources --docker-qa-dir <ruta> [--include-matrix] [--json]` (`src/fleet_sync/source_audit.py`) para auditar `fleet-manifest.json` contra `docker-bake.hcl`, matrices LTS secundarias y rutas de `buildqa.sh` bajo `SEC-PATH-01`.
  - Añadidos `--strict` (código `10` ante drift pendiente en `--dry-run`) y reportes atómicos `--report-md <ruta>` (`SEC-PATH-01`/`SEC-06`, `src/fleet_sync/reporting.py`) en `rotate`, registrando ambos módulos nuevos en `MANIFEST.json`.

## [1.1.3] - 2026-12-24

### Cambiado
- **Sincronización de Digests Multi-Arch Hub `1.2.2` y Paridad de Roadmap (`fleet-manifest.json`, `ROADMAP.{md,es.md}`, `tests/`):** Rotados `sinfallas/qa-11x-hub-api:1.2.2@sha256:9d521aa1...` y `sinfallas/qa-11x-hub-web:1.2.2@sha256:6cd349fa...` a los digests multi-arch en vivo de Docker Hub, actualizado `MANIFEST.json` de Launchpad a `1.1.3-1` y sincronizado `ROADMAP.{md,es.md}` (`45` imágenes, Cosign offline entregado en `v1.1.0`).

### Corregido
- **Lint CI y Cobertura BATS (`tests/lab/run-lab.py`, `Makefile`):** Refactorizado `_run_scenario` a despacho dirigido por tabla (`CC <= 5`, líneas `<= 100` caracteres) para pasar Ruff + `mypy --strict`, y excluido el helper auxiliar compartido `scripts/actualizar-grafos-graphify.sh` del denominador `kcov` en `qa-bats` (`99.39%` de cobertura en `scripts/fleet-sync.sh`).

## [1.1.2] - 2026-12-22

### Seguridad, Pruebas Temporales y Laboratorio (Remediación Auditoría 2026-12-22)
- **Vinculación de Host OCI y Guardia No-Root (`CON-04`, `CON-18`):** Restringido Basic Auth exclusivamente a hosts Docker Hub, claveada la caché de tokens por `(target_host, ...)`, validado `config.digest` con regex en `oci_client.py`, añadida validación `root:*` y limpieza de trap en `scripts/fleet-sync.sh` y verificación Cosign fail-closed en `tests/lab/verify_lab.py`.
- **L08, Gobernanza y `QA-LAB-11X-STD`:** Ampliado `[tool.mutmut]`, añadidas pruebas TTL de 3 fases y concurrencia atómica (`test_ola2b_rotator_and_ttl.unit.py`), `.agents/boundaries.json`, `scripts/actualizar-grafos-graphify.sh` y laboratorio `QA-LAB-11X-STD` de 5 escenarios (`tests/lab/run-lab.py --json`, con trampa real `127.0.0.1` loopback de 0 bytes).

### Documentación y Empaquetado
- **PPA Oficial en Vivo (`ppa:sinfallas/stuff`):** Documentada la instalación del paquete `.deb` firmado en vivo (`qa-11x-fleet-sync` para Ubuntu 24.04 LTS `noble` y Ubuntu 26.04 LTS `resolute`) en `README.{md,es.md}` y añadido `ubuntu-26.04` en `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`.

## [1.1.1] - 2026-12-18

### Agregado y Cambiado
- **Sincronización de Digests Multi-Arch Hub `1.2.1` y Manifiesto Symlink Launchpad:** Rotados `qa-11x-hub-api:1.2.1@sha256:0954bfa0...` y `qa-11x-hub-web:1.2.1@sha256:1c72f745...` en `fleet-manifest.json`, y actualizado `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json` con `/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh` + symlink `/usr/bin/qa-11x-fleet-sync`.
- **Estabilización Ola 5.5 (`v1.2.1`, `C-01`, `H-03`, `H-05`, `H-07`, `M-05`, `M-07`):**
  - Registrado `"group": "ops-11x"` (`7` digests OCI upstream reales para `ops-11x`) y sincronizados `qa-11x-hub` `1.2.0` + `base-python-poetry:3.15` (`C-01`, `H-03`).
  - Migrada la distribución Debian a payloads verificados para Launchpad.net (`packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`, `0` constructores `.deb`) (`H-05`), endurecido `oci_transport.py` con `_PinnedHTTPSConnection` pre-DNS, revalidación de redirecciones y `MAX_BYTES` (`H-07`), purgado `graphify-out/graphify-out/` anidado, actualizado `architecture/qa-11x-fleet-sync.calm.json` a `QA-11X v3.23` y regenerado Graphify AST (`810` nodos / `0` violaciones).
- **Mandato #5 — Economía Estricta de Tokens para Agentes IA (`QA-AI-TOKEN-ECON-01`, `src/fleet_sync/cli.py`, `tests/lab/verify_lab.py`, `tests/test_cli.unit.py`):**
  - Migrada la salida CLI `--json` a JSON compacto minificado libre de ANSI (`PASS <= 2 KB`) con truncamiento acotado de listas (`--limit` por defecto `20`, opt-in `--full`, `truncated: true`, `remaining: N`, `FAIL <= 8 KB`) y errores JSON compactos sin alterar `fleet.lock.json` ni sidecars en disco.
  - Añadidas aserciones offline `QA-AI-TOKEN-ECON-01` (`PASS <= 2 KB`, `FAIL` masivo `<= 8 KB`, `0` ANSI, `llms.txt <= 4 KB`, `AGENTS.md <= 8 KB`) en `tests/lab/verify_lab.py`.

## [1.1.0] - 2026-12-16

### Agregado
- **Ola 5 Pasos 17–19 (`5.1`/`5.2`/`5.3`, M49) — Catálogo de Flota de 36 Imágenes (`sinfallas/base-sast-opengrep:2.2.0`) y Cosign v3 Asimétrico Offline (`src/fleet_sync/cosign.py`, `src/fleet_sync/{cli,lockfile}.py`, `scripts/fleet-sync.sh`):**
  - Registrada la 36.ª entrada del catálogo `sast-opengrep` (`sinfallas/base-sast-opengrep:2.2.0@sha256:25f086e7...`, `"group": "qa-11x"`, `"source_dir": "base-sast-opengrep"`, `5` sondas runtime offline) y rotada `python-uv-3.15` a `@sha256:b7b2fe03...` (`13` sondas incl. `squawk v2.75.0`, `cosign v3.1.6`, `zizmor v1.33.1`), ambas certificadas en vivo vía `verify-contracts` (`non_root_ok: true`, `trivy_high: 0`, `trivy_critical: 0`).
  - Añadida firma asimétrica offline Cosign v3 en Python 3.15 stdlib puro (`export-lock --cosign-key <pem>` emitiendo sidecar separado `dist/fleet.lock.json.cosign.bundle` con cero mutación `I1` sobre `fleet.lock.json` y rechazo `QA-COSIGN-KEY-IN-REPO` de claves dentro de repositorios), verificación offline (`verify-lock --lockfile <ruta> [--cosign-pub <pem>] [--require-cosign]`) y verificación OCI solo-lectura (`verify-cosign --pub <pem>` exigiendo `@sha256:` con cero Docker socket / push).
  - Mejorado `--help` CLI con ejemplos y códigos de salida (`QA-CLI-DUAL-UX-01`) y co-evolucionadas Pytest (`98/98`, `99.53%` ramas, `cosign.py` `100%`), BATS/kcov (`11/11`) y `tests/lab/verify_lab.py` (`0.44s` Zero-Footprint).

## [1.0.0] - 2026-12-15

### Agregado
- Registrados los digests multi-arch reales (`linux/amd64`, `linux/arm64`) publicados en Docker Hub para `sinfallas/qa-11x-hub-api:1.0.0` (`sha256:77123579...`) y `sinfallas/qa-11x-hub-web:1.0.0` (`sha256:6c09185c...`) en `fleet-manifest.json` (`35` imágenes en total: `19` `qa-11x` + `16` `third-party`).
- Sidecar determinista `.sha256` (`fleet.lock.json.sha256` en formato `sha256sum -c`) y sidecar opcional HMAC-SHA256 con clave (`fleet.lock.json.hmac`, modo `0600`, controlado por `FLEET_SIGNING_KEY`) emitidos atómicamente en `export-lock`, más verificador fail-closed `verify_lockfile_sidecars(...)`.
- Sellado opcional HMAC-SHA256 con clave (`hmac_sha256`) para `fleet-certification.json` en `src/fleet_sync/cert_cache.py`, recomputado automáticamente en el re-anclaje `R2` (`reanchor_certification_manifest(...)`) y verificado fail-closed con `hmac.compare_digest` (stdlib puro Python 3.15, `dependencies = []`, `CC <= 5`).
- Target local Rule Zero de empaquetado Debian/Ubuntu `make build-deb` (`packaging/deb/control.in`, `Architecture: all`, `/usr/bin/qa-11x-fleet-sync` → `/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh`, `dist/qa-11x-fleet-sync_1.0.0_all.deb` + `dist/SHA256SUMS` + smoke test offline `.deb`).
- Snippet local opt-in post-build [`docs/buildqa-hook.sh.example`](docs/buildqa-hook.sh.example) que ejecuta `check --group qa-11x` + `verify-contracts --group qa-11x` localmente bajo `QA-GIT-GATE-01`.

### Cambiado
- Reenvío seguro de la variable opcional `FLEET_SIGNING_KEY` por nombre (`-e FLEET_SIGNING_KEY`, sin exponer valores en `argv`) en `scripts/fleet-sync.sh` (`100755`, cobertura `kcov` `99.20%`).
- Graduados los Hitos 1–3 (`v0.2.0–v1.0.0`) a `1.0.0` en `pyproject.toml`, `src/fleet_sync/__init__.py`, `architecture/qa-11x-fleet-sync.calm.json` y documentación bilingüe (`96/96` Pytest `99.47%` cob., `82.51%` `mutmut` MSI, `make qa-lab` Zero-Footprint).

## [0.2.0] - 2026-12-14

### Agregado
- Especificación funcional EARS aprobada ([`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`](docs/specs/features/v020-fleet-lock-and-enterprise.spec.md)) y modelo de arquitectura FINOS CALM `1.2` válido ([`architecture/qa-11x-fleet-sync.calm.json`](architecture/qa-11x-fleet-sync.calm.json)).
- Laboratorio embebido offline en `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, `mutants/` adversarios, `verify_lab.py`) conectado a `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint).
- Suite dedicada `tests/test___main__.unit.py` cubriendo `python3 -m fleet_sync` y compuerta de mutación offline `make qa-mutation` (`mutmut >= 80%` MSI).
- Helpers atómicos `reanchor_certification_manifest(...)` y resolución de caché XDG por defecto `resolve_default_cert_cache()` (`${FLEET_SYNC_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/qa-11x-fleet-sync}/fleet-certification.json`), más alias CLI retrocompatible `--cert-cache`.
- Documentos bilingües de gobernanza comunitaria ([`CONTRIBUTING.md`](CONTRIBUTING.md) / [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) y [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) / [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md)).
- Hoja de Ruta Viva bilingüe ([`ROADMAP.md`](ROADMAP.md) y [`ROADMAP.es.md`](ROADMAP.es.md)) con hitos desde `v0.2.0` hasta `v1.0.0`.
- Separación por grupos en el catálogo (`"group": "qa-11x" | "third-party"`), metadato `"source_dir"` vinculando cada imagen `qa-11x` a su repositorio en `docker-qa/`, y filtro `--group` en `check`, `plan-contracts`, `verify-contracts` y `export-lock`.

### Cambiado
- Corregida la regresión `R2` de invalidación de certificación tras `rotate --apply`: `rotator.py` re-ancla atómicamente `manifest_sha256` en `fleet-certification.json` (modo `0600`) al actualizar `fleet-manifest.json`, conservando `certified: true` y `certified_at` en un `export-lock` inmediato (`dist/fleet.lock.json` `schema_version: "1.0"`).
- Actualizado `scripts/fleet-sync.sh` (`100755`, cero `docker.sock`) para resolver modo dual clone Git / `.deb` con `readlink -f`, usar el directorio de caché XDG por defecto (`:rw` en `verify-contracts` y `rotate --apply`, `:ro` en `rotate --dry-run` y `export-lock`) y soportar rutas externas escribibles en `--manifest` junto a `/app:ro`.
- Subido `.qa-11x.json` a `tier: "enterprise"` (`schemaVersion: 3`, `roadmapPolicy: "living"`) y sincronizados `README.{md,es.md}` / `TESTING.{md,es.md}` con la nota destacada de uso independiente y el mapa unificado de `10` repositorios `tecno-consultores/*`.
- Alineado `fleet-manifest.json` con los 12 repositorios activos de `docker-qa` (`17` entradas `qa-11x` incluyendo `sinfallas/flutter-debug:3.50` y `sinfallas/flutter-builder:latest`, retirando `sinfallas/base-python-poetry:3.15`) más `16` sidecars `third-party` (`33` entradas en total).

### Seguridad
- Endurecido `src/fleet_sync/oci_client.py` (stdlib puro Python 3.15, `CC <= 5`, `mypy --strict`): `_HttpsOnlyRedirectHandler` elimina cabeceras `Authorization` en redirecciones HTTPS cross-host/cross-port y `validate_auth_realm_url` rechaza URLs no-HTTPS, `localhost`/`*.localhost` e IPs literales privadas, loopback, link-local, multicast, reservadas, sin especificar e IPv4-mapeadas (`RFC1918`, `127.0.0.0/8`, `::1`, `169.254.169.254`, `fc00::/7`, `fe80::/10`) en `realm` de `WWW-Authenticate`.
- Endurecido `src/fleet_sync/rotator.py` pasando `-c safe.directory=<resolved_repo_root>` a `git ls-files -z` (`shell=False`) y fallando cerrado ante errores de Git o escapes `SEC-PATH-01` en lugar de degradar silenciosamente a escaneo de archivos sin seguimiento.

## [0.1.0] - 2026-12-13

### Agregado
- Catálogo declarativo OCI de 32 imágenes en `fleet-manifest.json` (`16` imágenes base `sinfallas/*` + `16` sidecars de terceros) con plataformas multi-arch, umbrales Trivy, patrones de prefijo corto y *runtime probes* declarativos (incluyendo bloqueo arquitectónico de `npm` en `base-node-ionic:26` y paridad ABI OpenTelemetry en `base-python-uv:3.15`).
- Motor puro en biblioteca estándar de Python 3.15 en `src/fleet_sync/` (`manifest.py`, `oci_client.py`, `contracts.py`, `rotator.py`, `lockfile.py`, `cli.py`, `__main__.py`) sin dependencias externas de runtime, `mypy --strict` y `CC <= 5`.
- Wrapper Bash Rule Zero en el host (`scripts/fleet-sync.sh`, modo `100755`) con soporte para `check`, `verify-contracts`, `rotate` y `export-lock`, cero montaje de `/var/run/docker.sock` y ejecución estricta de 1 contenedor a la vez.
- Infraestructura Docker QA efímera (`pyproject.toml`, `docker-compose.qa.yml`, `Makefile`, `lefthook.yml`, `.github/workflows/ci.yml` solo-lectura) y documentación bilingüe de gobernanza QA-11X.
- Pruebas unitarias offline (`tests/test_*.unit.py`, cobertura `>= 95%` en líneas y ramas) y suite BATS + `kcov` rootless (`tests/bats/test_fleet_sync.bats`, cobertura `>= 95%`).
