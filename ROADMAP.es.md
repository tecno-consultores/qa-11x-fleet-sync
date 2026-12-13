<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Hoja de Ruta Viva (`ROADMAP.es.md`) — `qa-11x-fleet-sync`

> 🌐 **Idioma:** [🇬🇧 Read in English](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** `qa-11x-fleet-sync` (`tecno-consultores/qa-11x-fleet-sync`)  
**Plano de Control del Ecosistema:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Arquitectura:** Motor OCI puro en stdlib Python 3.15 (`dependencies = []`) + wrapper Bash Rule Zero en host (`0` `docker.sock`, soberanía `100%` local bajo `QA-GIT-GATE-01`)

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A — Standard QA-11X):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que mantenedores y agentes IA vean prioridades vigentes sin ruido histórico.
> 2. Cuando un hito alcanza `100%`, sus entregables se resumen bajo `## [Unreleased]` en [`CHANGELOG.es.md`](CHANGELOG.es.md) (con espejo en `CHANGELOG.md`) y se gradúa fuera de `ROADMAP.{md,es.md}`.
> 3. **Historial Entregado (`v0.1.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance, Versión Objetivo, Ola y Dependencias | Prioridad y Criterios de Salida Verificables | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Hito 1** | `v0.2.0` (**Ola 1**, deps: ninguna) — Alineación `docker-qa`, Fix `R2` Lockfile, Hardening SSRF, Gobernanza Enterprise, Modo Dual `.deb` y Lab Embebido | **Alta** · `make qa-all`, `make qa-mutation` (`>= 80%` MSI), `make qa-lab` (`< 60s` offline), `R2` lockfile post-`rotate` con `certified: true`, `tier: "enterprise"` | 🚧 En Progreso | `20%` |
| **Hito 2** | `v0.3.0` (**Ola 2**, deps: Hito 1) — Caché Trivy Offline, Auditoría `docker-bake.hcl`, Empaquetado `.deb` y Entradas Hub | **Alta** · Escaneo tarball Trivy offline (`--network none --read-only`), `audit-sources`, `rotate --dry-run --strict` y `make build-deb` en verde | ⏳ Pendiente | `0%` |
| **Hito 3** | `v1.0.0` (**Ola 3**, deps: Hito 2 + `qa-testing-blueprints` Hito 44 + `qa-11x-lab` E2E) — Sidecar Firmado, Hook `buildqa.sh` y Certificación Ecosistémica | **Media** · `fleet.lock.json` v1.0 certificado en `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` cob., `>= 80%` MSI, `0` hallazgos STIG/OWASP | ⏳ Pendiente | `0%` |

---

## 🚧 Hito 1: `v0.2.0` — Alineación `docker-qa`, Fix `R2` Lockfile, Hardening SSRF, Gobernanza Enterprise, Modo Dual `.deb` y Lab Embebido

- [x] Alinear `fleet-manifest.json` con los **12 repositorios activos de `docker-qa`** (`17` entradas `qa-11x` incluyendo `sinfallas/flutter-debug:3.50` y `sinfallas/flutter-builder:latest`, retirando `base-python-poetry`, más `16` sidecars `third-party` = `33` entradas totales).
- [x] Separar entradas del catálogo por `"group"` (`"qa-11x"` frente a `"third-party"`), vincular `"source_dir"` a cada imagen `qa-11x` y exponer `--group` en `check`, `plan-contracts`, `verify-contracts` y `export-lock`.
- [ ] Corregir la invalidación de certificación tras `rotate --apply` (regresión `R2`): re-anclar `manifest_sha256` en `.agents/.cache/fleet-certification.json` cuando `rotator.py` actualiza `fleet-manifest.json` para que un `export-lock` inmediato conserve `certified: true` y `certified_at` en `dist/fleet.lock.json`.
- [ ] Congelar `dist/fleet.lock.json` (`schema_version: "1.0"`) como Fuente Única de Verdad del ecosistema (`manifest_sha256`, `certified_at`, `images[{id, group, repo, tag, digest, platforms, certified, source_dir?}]`) consumida por `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters` y `qa-11x doctor` opt-in.
- [ ] Endurecer `src/fleet_sync/oci_client.py` y `src/fleet_sync/rotator.py` (stdlib puro): limpiar cabeceras `Authorization` en redirecciones HTTPS cross-host en `_HttpsOnlyRedirectHandler`, rechazar hosts IP privados/link-local (`RFC1918`, `169.254.169.254`) en URLs `realm` de `WWW-Authenticate` y evitar fallback silencioso de `git ls-files` ante desajustes de `safe.directory`.
- [ ] Añadir `tests/test___main__.unit.py` dedicada y target `make qa-mutation` (`mutmut >= 80%` MSI) para cerrar las capas pendientes de `audit_test_pyramid_gaps`.
- [ ] Construir el laboratorio embebido offline en `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, mutantes adversarios, `verify_lab.py`) y conectar `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint, cubriendo `R2`).
- [ ] Ejecutar la primera rotación certificada en vivo (`./scripts/fleet-sync.sh verify-contracts --group qa-11x` → `rotate --apply`) sobre repositorios hermanos QA-11X (`qa-testing-blueprints`, `qa-11x-lab`, `qa-11x-website`).
- [ ] Redactar especificación EARS `APPROVED` (`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`), subir `.qa-11x.json` a `tier: "enterprise"`, sincronizar el bloque unificado de `10` repositorios (`tecno-consultores/*`) en `README.{md,es.md}`, y añadir una nota destacada al inicio de `README.{md,es.md}` aclarando el modelo de instalación y uso independiente (se clona aparte o se instala por `.deb`, nunca se incrusta en repositorios de usuario, sin PyPI, nunca integrado dentro de `sinfallas/base-python-uv:3.15` para evitar dependencia circular, ejecutado vía `./scripts/fleet-sync.sh <comando> --repo <ruta>`).
- [ ] Refactorizar la ruta por defecto del caché de certificación hacia `${XDG_CACHE_HOME:-$HOME/.cache}/qa-11x-fleet-sync/`, soportar rutas externas escribibles en `--manifest` junto al catálogo base de solo lectura y usar `readlink -f` en `scripts/fleet-sync.sh` para operar de forma idéntica tanto desde clone Git local como desde instalación `.deb` solo-lectura en `/usr/share/qa-11x-fleet-sync/`.

---

## ⏳ Hito 2: `v0.3.0` — Caché Trivy Offline, Auditoría `docker-bake.hcl`, Empaquetado `.deb` y Entradas Hub

- [ ] Soportar caché persistente de lectura/escritura y modo offline para la BD de vulnerabilidades Trivy (`--trivy-cache-dir`, `--offline-trivy-db`) más escaneo de tarball local (`docker save` montado `:ro` en un contenedor Trivy `--network none --read-only`) para eliminar descargas redundantes en ejecuciones secuenciales de `verify-contracts`.
- [ ] Incorporar `audit-sources --docker-qa-dir <ruta>` para contrastar `docker-qa/*/docker-bake.hcl` y las rutas de `buildqa.sh` contra `fleet-manifest.json` (detectando directorios faltantes, rutas rotas o tags sin fijar).
- [ ] Soportar de forma opt-in las matrices secundarias de versiones LTS declaradas en `docker-bake.hcl` (Python `3.11–3.14`, Node `22/24`, PHP `8.2–8.4`) bajo un perfil `--include-matrix` sin penalizar la latencia de `check`.
- [ ] Validar paridad de digests en `README.md`, `TESTING.md` y `stackRegistry.ts` mediante `rotate --dry-run --strict` y añadir `--report-md <ruta>` a `rotate --dry-run` y `check` para generar resúmenes legibles multi-repo antes de sellar commits locales.
- [ ] Añadir target local Rule Zero de empaquetado Debian/Ubuntu `make build-deb` (`dpkg-deb --build --root-owner-group`, `Architecture: all`, `Recommends: docker.io | docker-ce-cli`, `/usr/bin/qa-11x-fleet-sync` → `/usr/share/qa-11x-fleet-sync/` y `SHA256SUMS`) como canal alternativo junto al clone Git, validado con una prueba smoke de instalación `.deb` offline en Docker.
- [ ] Registrar `sinfallas/qa-11x-hub-api` y `sinfallas/qa-11x-hub-web` en `fleet-manifest.json` una vez publicadas en Docker Hub por `qa-11x-hub` (`v0.2.0`) para que los digests multi-arch del Hub participen en `check`, `verify-contracts` y `export-lock`.

---

## ⏳ Hito 3: `v1.0.0` — Sidecar Firmado, Hook `buildqa.sh` y Certificación Ecosistémica

- [ ] Emitir sidecar determinista SHA-256 y HMAC-SHA256 con clave opcional (`fleet.lock.json.sha256` / `FLEET_SIGNING_KEY` vía env) durante `export-lock`, más sellado HMAC opcional para `.agents/.cache/fleet-certification.json` (stdlib puro Python 3.15, cero dependencias runtime externas).
- [ ] Proveer un snippet local opt-in post-build para `docker-qa/buildqa.sh` que ejecute `./scripts/fleet-sync.sh check --group qa-11x && ./scripts/fleet-sync.sh verify-contracts --group qa-11x` tras compilaciones multi-arch (100% local bajo `QA-GIT-GATE-01`, cero push automático).
- [ ] Certificar `dist/fleet.lock.json` (`schema_version: "1.0"`) dentro de las suites cross-repo `E2E-01` y `E2E-02` de `qa-11x-lab`, y alinear las alertas opt-in de `qa-11x doctor --fleet-lock` / `inspect_project_config` con `qa-testing-blueprints` (`Hito 44`).
- [ ] Etiquetar y certificar `v1.0.0` con `>= 95%` de cobertura Python en líneas/ramas, `>= 95%` en `kcov` rootless Bash, `>= 80%` MSI, `0` hallazgos STIG/OWASP y paridad `QA-GIT-MODE-01` (`100755`) en `scripts/fleet-sync.sh`.

---

## 🧪 Diseño del Laboratorio

### Laboratorio Embebido Offline (`tests/lab/`)
- **Ubicación y Política Cero Repos `-lab`:** Embebido directamente en `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}` (sin crear un repositorio `-lab` separado).
- **Fixtures Trimodales:**
  - *Virgen:* `fleet-manifest.json` mínimo válido sin `.agents/.cache/fleet-certification.json` (verifica bloqueo fail-closed de `rotate --apply` y `export-lock` limpio con `certified: false`).
  - *Nominal:* Manifiesto de dos imágenes + `fleet-certification.json` `PASSED` válido + repositorio consumidor sintético (`docker-compose.qa.yml` + `Makefile`) ejercitando `rotate --dry-run` → `rotate --apply` → `export-lock` (`R2`: `certified: true` y `certified_at` intactos tras actualizar el manifiesto).
  - *Degradado:* Caché de certificación expirada (`> 24h`), `summary_sha256` alterado, `manifest_sha256` discrepante, tag de imagen sin `@sha256:` y JSON con claves duplicadas.
- **Mutantes Adversarios Negativos:** `rotate --apply` sin certificación `PASSED`, traversal `SEC-PATH-01` (`../`) y escape por symlink fuera de la raíz del repo, digest truncado (`< 64` hex) y fuga de cabecera `Authorization` cross-host / SSRF de IP privada en `realm` mediante mocks de transporte de `oci_client.py`.
- **Comando Offline y Presupuesto:** `make qa-lab` ejecuta `docker compose -f docker-compose.qa.yml run --rm -T qa-python python3 tests/lab/verify_lab.py` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `QA-DOCKER-LOOP-01`), montando fixtures `:ro` hacia `/tmp`, verificando Zero-Footprint antes/después y completando en `< 60s`.

### Participación E2E Cross-Repo (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** El paso 2 ejecuta `export-lock` offline sobre un manifiesto certificado en sandbox y genera `bus/fleet.lock.json` (`schema_version: "1.0"`), consumido directamente por `qa-11x-compliance-bundle` (paso 4) y `qa-11x-hub` (paso 5) sin adaptadores de esquema.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Inyecta un mutante `fleet.lock.json` no certificado o en deriva en el bus para validar el fallo cerrado aguas abajo garantizando Zero-Footprint en `qa-11x-fleet-sync` montado `:ro`.

---

## 🔗 Contratos de Integración y No-Regresión

| Artefacto / Esquema | Rol | Contrapartes | `schema_version` | Política de Compatibilidad y No-Regresión |
| :--- | :---: | :--- | :---: | :--- |
| `fleet-manifest.json` | Dueño | `qa-11x-fleet-sync`, `docker-qa` | `"1.0"` | JSON estricto (sin claves duplicadas), `skip_paths` bajo `SEC-PATH-01`, `@sha256:<64-hex>` obligatorio. |
| `.agents/.cache/fleet-certification.json` | Dueño | `qa-11x-fleet-sync` (`verify-contracts` → `rotate` → `export-lock`) | `"1.0"` | TTL fail-closed (`24h`), `summary_sha256` canónico, `R2` re-anclado tras `rotate --apply`. |
| `dist/fleet.lock.json` | **Dueño** | `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`, `qa-testing-blueprints` (`doctor` opt-in) | `"1.0"` | Fuente Única de Verdad congelada (`manifest_sha256`, `certified_at`, `images[]`); solo campos aditivos en `1.x`. |
| Trivy JSON (`SchemaVersion`, `Results[]`) | Consumidor | `aquasec/trivy` (Docker efímero) | `2` | Fallo cerrado ante JSON vacío/corrupto o `HIGH/CRITICAL` por encima de `trivy_gate`. |

- **Invariantes de No-Regresión:** Cero montaje de `/var/run/docker.sock` en cualquier contenedor; estrictamente 1 contenedor a la vez (`QA_MAX_CONCURRENT_CONTAINERS=1`); stdlib puro Python 3.15 (`dependencies = []`, `mypy --strict`, Ruff `C901 <= 5`, `>= 95%` cobertura líneas/ramas); `scripts/fleet-sync.sh` en modo `100755` (`QA-GIT-MODE-01`); cero bots de deploy/push/PR en CI (`QA-GIT-GATE-01`).

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **OCI 1.1 Referrers API, autenticación privada GHCR/MCR y verificación Cosign/Sigstore (pospuesto post-`v1.0.0`):** Bajo retorno inmediato para las 33 imágenes públicas del catálogo e introduce acoplamiento PKI/red incompatible con el ciclo offline-first `v0.2.0–v1.0.0`.
- **Dependencias runtime externas en Python, publicación en PyPI o integrar `fleet-sync` dentro de `sinfallas/base-python-uv:3.15`:** Descartado permanentemente (`dependencies = []`, evita dependencia circular con la imagen base que audita; el paquete `.deb` opcional envuelve la CLI de host en solo-lectura reutilizando `base-python-uv:3.15` sin alterarla).
- **Bots automatizados de PR, rotaciones remotas en CI o `git push` automático:** Vetado permanentemente por `QA-GIT-GATE-01` (soberanía 100% local del operador; `.github/workflows/ci.yml` permanece solo-verificación).
- **Montaje de `/var/run/docker.sock` dentro de contenedores:** Vetado permanentemente por Rule Zero; la orquestación de contenedores permanece exclusivamente en el wrapper Bash de host (`scripts/fleet-sync.sh`).
- **Repositorio separado `qa-11x-fleet-sync-lab`:** Descartado permanentemente; todos los fixtures de laboratorio y mutantes negativos viven en `tests/lab/`.
