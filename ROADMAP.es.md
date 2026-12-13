<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Hoja de Ruta Viva (`ROADMAP.es.md`) — `qa-11x-fleet-sync`

> 🌐 **Idioma:** [🇬🇧 Read in English](ROADMAP.md) · **Español (Espejo 1:1)**

**Proyecto:** `qa-11x-fleet-sync` (`tecno-consultores/qa-11x-fleet-sync`)  
**Arquitectura:** Motor OCI puro en stdlib Python 3.15 + wrapper Bash Rule Zero en host (`0` `docker.sock`, soberanía `100%` local)

> **POLÍTICA DE HOJA DE RUTA VIVA (Patrón A — Standard QA-11X):**
> 1. Este archivo registra **únicamente hitos activos (`🚧 En Progreso`) y planificados (`⏳ Pendiente`)** para que mantenedores y agentes IA vean prioridades vigentes sin ruido histórico.
> 2. Cuando un hito alcanza `100%`, sus entregables se resumen bajo `## [Unreleased]` en [`CHANGELOG.es.md`](CHANGELOG.es.md) (y [`CHANGELOG.md`](CHANGELOG.md)) y se gradúa fuera de `ROADMAP.{md,es.md}`.
> 3. **Historial Entregado (`v0.1.0`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance y Versión Objetivo | Prioridad | Estado | Progreso |
| :--- | :--- | :---: | :---: | :---: |
| **Hito 1** | `v0.2.0` — Alineación con `docker-qa`, Filtro por Grupos y Compuerta de Mutación | Alta | 🚧 En Progreso | `50%` |
| **Hito 2** | `v0.3.0` — Matriz Completa `docker-bake.hcl` y Auditoría de Fuentes `docker-qa` | Alta | ⏳ Pendiente | `0%` |
| **Hito 3** | `v0.4.0` — Atestación de Lockfile, Caché Trivy Offline y Reportes Diff Multi-Repo | Media | ⏳ Pendiente | `0%` |
| **Hito 4** | `v1.0.0` — Enlace Local con `buildqa.sh` e Integración con `qa-11x doctor` | Media | ⏳ Pendiente | `0%` |

---

## 🚧 Hito 1: `v0.2.0` — Alineación con `docker-qa`, Filtro por Grupos y Compuerta de Mutación

- [x] Alinear `fleet-manifest.json` con los **12 repositorios activos de `docker-qa`** (`base-bash-qa`, `base-dotnet`, `base-go`, `base-java`, `base-mobile-appium`, `base-node-ionic`, `basephpcomposer`, `base-pyhton-uv`, `base-rust`, `flutter-builder` [`base-flutter`, `flutter-debug`, `flutter-builder`], `karate-labs-docker`, `remote-graphify`), retirando `base-python-poetry` de la flota propia.
- [x] Separar entradas del catálogo por `"group"` (`"qa-11x"` frente a `"third-party"`), vincular `"source_dir"` a cada imagen `qa-11x` y exponer `--group` en `check`, `plan-contracts`, `verify-contracts` y `export-lock`.
- [ ] Añadir `tests/test___main__.unit.py` dedicada y target `make qa-mutation` (`mutmut >= 80%` MSI) para cerrar las capas pendientes de `audit_test_pyramid_gaps`.
- [ ] Ejecutar la primera rotación certificada en vivo (`./scripts/fleet-sync.sh verify-contracts --group qa-11x` → `rotate --apply`) sobre repositorios hermanos QA-11X (`qa-testing-blueprints`, `qa-11x-lab`, `qa-11x-website`).

## ⏳ Hito 2: `v0.3.0` — Matriz Completa `docker-bake.hcl` y Auditoría de Fuentes `docker-qa`

- [ ] Incorporar el subcomando `audit-sources --docker-qa-dir <ruta>` para contrastar `docker-qa/*/docker-bake.hcl` y las rutas de `buildqa.sh` contra `fleet-manifest.json` (detectando carpetas faltantes, rutas rotas o tags sin fijar).
- [ ] Soportar de forma opt-in las matrices secundarias de versiones LTS declaradas en `docker-bake.hcl` (Python `3.11–3.14`, Node `22/24`, PHP `8.2–8.4`) mediante un perfil `--include-matrix` sin penalizar la latencia de `check`.
- [ ] Validar paridad de digests en `README.md` / `TESTING.md` / `stackRegistry.ts` directamente con `rotate --dry-run --strict`.

## ⏳ Hito 3: `v0.4.0` — Atestación de Lockfile, Caché Trivy Offline y Reportes Diff Multi-Repo

- [ ] Emitir atestación determinista SHA-256 / HMAC opcional (`fleet.lock.json.sha256` / metadatos de verificación Cosign) al ejecutar `export-lock`.
- [ ] Soportar caché persistente de base de datos Trivy (`--trivy-cache-dir` + `--offline-trivy-db`) para evitar descargas redundantes durante ejecuciones secuenciales de `verify-contracts`.
- [ ] Añadir `--report-md <ruta>` a `rotate --dry-run` / `check` para producir resúmenes legibles multi-repo antes de sellar commits locales.

## ⏳ Hito 4: `v1.0.0` — Enlace Local con `buildqa.sh` e Integración con `qa-11x doctor`

- [ ] Proveer un hook local opt-in post-build para `docker-qa/buildqa.sh` que ejecute `./scripts/fleet-sync.sh check --group qa-11x && ./scripts/fleet-sync.sh verify-contracts --group qa-11x` tras las compilaciones multi-arch (100% local, cero push automático).
- [ ] Integrar la verificación del esquema `fleet.lock.json` en `@sinfallas/mcp-qa-11x` (`qa-11x doctor` / `inspect_project_config`) para alertar a repositorios consumidores ante digests retirados o en deriva.
- [ ] Etiquetar y certificar `v1.0.0` con `100%` en capas aplicables de la pirámide QA-11X (`>= 95%` cobertura líneas/ramas, `>= 80%` MSI, `0` hallazgos STIG/OWASP).
