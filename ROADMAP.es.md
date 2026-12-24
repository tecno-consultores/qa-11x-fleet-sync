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
> 3. **Historial Entregado (`v0.1.0–v1.1.3`):** Preservado permanentemente en [`CHANGELOG.es.md`](CHANGELOG.es.md), [`TESTING.es.md`](TESTING.es.md), [`SECURITY.es.md`](SECURITY.es.md) y `git log`.

---

## 📊 Hitos Activos y Planificados

| Hito | Alcance, Versión Objetivo, Ola y Dependencias | Prioridad y Criterios de Salida Verificables | Estado | Progreso |
| :--- | :--- | :--- | :---: | :---: |
| **Backlog Post-`v1.1.x`** | `v1.2.0+` (Opcional / Pospuesto) — Auditorías Locales `docker-qa`, Caché Trivy Tarball Offline y Matrices LTS Secundarias | **Baja** · Mejoras estrictamente opt-in post-`v1.1.x`; cero cambios con ruptura en `fleet.lock.json` `"1.0"` | ⏳ Pendiente | `0%` |

---

## ⏳ Backlog Post-`v1.1.x` (Opcional / Pospuesto)

- [ ] Ejecutar una rotación certificada en vivo bajo control del operador (`./scripts/fleet-sync.sh verify-contracts --group qa-11x` → `rotate --apply`) sobre repositorios hermanos cuando cambien los digests upstream de imágenes base.
- [ ] Soportar caché persistente de lectura/escritura y modo offline para la BD de vulnerabilidades Trivy (`--trivy-cache-dir`, `--offline-trivy-db`) más escaneo de tarball local (`docker save` montado `:ro` en un contenedor Trivy `--network none --read-only`).
- [ ] Incorporar `audit-sources --docker-qa-dir <ruta>` para contrastar `docker-qa/*/docker-bake.hcl` y las rutas de `buildqa.sh` contra `fleet-manifest.json`.
- [ ] Soportar de forma opt-in las matrices secundarias de versiones LTS declaradas en `docker-bake.hcl` (Python `3.11–3.14`, Node `22/24`, PHP `8.2–8.4`) bajo `--include-matrix`.
- [ ] Añadir `rotate --dry-run --strict` y `--report-md <ruta>` para resúmenes legibles multi-repo.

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
| `dist/fleet.lock.json` + `.sha256`/`.hmac`/`.cosign.bundle` | **Dueño** | `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`, `qa-testing-blueprints` (`doctor --fleet-lock`), `ops-11x` | `"1.0"` | Fuente Única de Verdad congelada (`manifest_sha256`, `certified_at`, `images[]`, `45` entradas: `21` `qa-11x` + `16` `third-party` + `8` `ops-11x`) con sidecars deterministas `.sha256`, `.hmac` con clave opcional y `.cosign.bundle` separado; solo campos aditivos en `1.x`. |
| Trivy JSON (`SchemaVersion`, `Results[]`) | Consumidor | `aquasec/trivy` (Docker efímero) | `2` | Fallo cerrado ante JSON vacío/corrupto o `HIGH/CRITICAL` por encima de `trivy_gate`. |

- **Invariantes de No-Regresión:** Cero montaje de `/var/run/docker.sock` en cualquier contenedor; estrictamente 1 contenedor a la vez (`QA_MAX_CONCURRENT_CONTAINERS=1`); stdlib puro Python 3.15 (`dependencies = []`, `mypy --strict`, Ruff `C901 <= 5`, `>= 95%` cobertura líneas/ramas); `scripts/fleet-sync.sh` en modo `100755` (`QA-GIT-MODE-01`); cero bots de deploy/push/PR en CI (`QA-GIT-GATE-01`).

---

## 🚫 Fuera de Alcance / Decisiones de No-Hacer

- **OCI 1.1 Referrers API, autenticación privada GHCR/MCR y logs públicos online Sigstore/Rekor (pospuesto post-`v1.1.x`):** Bajo retorno inmediato para las 45 imágenes públicas del catálogo e introduce acoplamiento PKI/red incompatible con la verificación offline-first (la firma offline Cosign v3 con sidecar separado `.cosign.bundle` y `verify-cosign` en solo lectura se entregaron en `v1.1.0`).
- **Dependencias runtime externas en Python, publicación en PyPI, `.deb` construidos por IA o integrar `fleet-sync` dentro de `sinfallas/base-python-uv:3.15`:** Descartado permanentemente (`dependencies = []`, evita dependencia circular con la imagen base que audita; la distribución Debian/Ubuntu entrega payloads limpios verificados + `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json` para construcción manual del operador en Launchpad.net `ppa:sinfallas/stuff`).
- **Bots automatizados de PR, rotaciones remotas en CI o `git push` automático:** Vetado permanentemente por `QA-GIT-GATE-01` (soberanía 100% local del operador; `.github/workflows/ci.yml` permanece solo-verificación).
- **Montaje de `/var/run/docker.sock` dentro de contenedores:** Vetado permanentemente por Rule Zero; la orquestación de contenedores permanece exclusivamente en el wrapper Bash de host (`scripts/fleet-sync.sh`).
- **Repositorio separado `qa-11x-fleet-sync-lab`:** Descartado permanentemente; todos los fixtures de laboratorio y mutantes negativos viven en `tests/lab/`.
