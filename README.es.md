<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-fleet-sync`

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](README.md) · **Español (Espejo 1:1)** · 📚 **[Documentación Completa (`docs-11x`)](https://docs-11x.tecnoconsultores.net/es/qa-11x/repos/qa-11x-fleet-sync/)**

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Tier: Enterprise](https://img.shields.io/badge/QA--11X-Enterprise-22d3ee.svg)](.qa-11x.json)
[![Python 3.15 stdlib](https://img.shields.io/badge/Python-3.15_stdlib-22d3ee.svg)](pyproject.toml)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero-y-soberanía-local)
[![QA-11X Ecosystem](https://img.shields.io/badge/Ecosystem-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x-ecosystem)

**Verificador local-first de digests OCI, certificador de contratos en tiempo de ejecución y rotador atómico de `@sha256:` para la flota de contenedores Docker de [QA-11X](https://github.com/tecno-consultores/qa-11x).**

> **Modelo de Uso Independiente (Importante):**
> - **Instalar vía PPA Oficial de Ubuntu o Clonar Aparte:** Instala el paquete `.deb` firmado en vivo en Ubuntu 24.04 LTS (`noble`) / 26.04 LTS (`resolute`) desde [`ppa:sinfallas/stuff`](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff) (`sudo add-apt-repository ppa:sinfallas/stuff && sudo apt update && sudo apt install qa-11x-fleet-sync`, instalando `/usr/bin/qa-11x-fleet-sync` → `/usr/share/qa-11x-fleet-sync/`), o clona `qa-11x-fleet-sync` fuera de tus repositorios de aplicación (`packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`). **Nunca incrustes ni copies esta herramienta dentro de repositorios de usuario.**
> - **Cero PyPI y Cero Integración Circular en la Imagen Base:** Biblioteca estándar pura de Python 3.15 (`dependencies = []`, sin publicación en PyPI). **Nunca se integra dentro de `sinfallas/base-python-uv:3.15`** para evitar dependencia circular con la propia imagen base que audita.
> - **Ejecución Externa sobre Repositorios Objetivo:** Invócala desde tu copia independiente (o `/usr/bin/qa-11x-fleet-sync` mediante `readlink -f`) apuntando a repositorios y manifiestos externos:
>   `./scripts/fleet-sync.sh <check|verify-contracts|rotate|export-lock> [--manifest <ruta>] [--repo <ruta>]`

`qa-11x-fleet-sync` previene fallos de `404 not found` en runners fríos y regresiones silenciosas de runtime a través de espacios de trabajo multi-repo QA-11X (`qa-11x`, `qa-11x-lab`, `qa-11x-website` y repositorios consumidores) cada vez que se reconstruyen imágenes base (`sinfallas/*`) o sidecars de terceros.

---

## Por qué existe esta herramienta

Fijar imágenes Docker por digest OCI multi-arquitectura (`@sha256:...`) es obligatorio para seguridad de cadena de suministro, pero introduce dos riesgos operativos recurrentes al actualizar imágenes base:

1. **Digests retirados (`404 Not Found`):** Las imágenes en caché local ocultan el borrado del manifiesto en el registro hasta que un runner CI frío o una estación limpia falla al descargar.
2. **Deriva de runtime con ruptura:** Las reconstrucciones endurecidas pueden cambiar herramientas embebidas (por ejemplo, bloquear `npm`/`npx` en favor de `pnpm`, o actualizar `opentelemetry-sdk` en imágenes Python).

`qa-11x-fleet-sync` impone un flujo local estricto **Check → Verify Contracts → Rotate → Export Lock** para que un digest **nunca** se promueva sin pasar primero plataformas multi-arch, *runtime probes* y compuerta de seguridad Trivy (`HIGH/CRITICAL = 0`).

---

## Rule Zero y Soberanía Local

- **Control 100% local (`QA-GIT-GATE-01`):** Sin GitHub Actions de despliegue remoto, sin bots automáticos de PR y sin `git push` automático. GitHub Actions ejecuta exclusivamente verificación en solo-lectura (`permissions: contents: read`, `persist-credentials: false`, Actions fijadas por SHA-40). Cada rotación, commit y push permanece bajo control explícito del operador local.
- **Cero contaminación del host (`Rule Zero`):** Solo requiere Docker Engine en el host (sin Python, `pip`, `node`, `jq` ni `make` en el host).
- **Cero montaje de `docker.sock`:** `check`, `rotate` y `export-lock` corren en contenedores efímeros `--cap-drop=ALL --read-only`; `verify-contracts` se orquesta desde el wrapper Bash del host lanzando **1 contenedor efímero no-root a la vez** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`).
- **Endurecimiento SSRF, Pre-DNS Pinning y Redirecciones (`SEC-SSRF-01`):** El transporte OCI en stdlib puro Python 3.15 rechaza URLs no-HTTPS, pre-resuelve cada host mediante `socket.getaddrinfo` bloqueando IPs no globales (RFC1918, CGNAT `100.64.0.0/10`, loopback, link-local/IMDS `169.254.0.0/16`, multicast, unspecified, reservadas, IPv6 ULA/link-local/IPv4-mapeadas/6to4/Teredo), fija el socket TCP a la IP verificada con SNI TLS + cabecera `Host` del host original (cerrando TOCTOU de DNS rebinding), limita redirecciones (`<= 5`), elimina `Authorization` al cambiar de origen y acota lecturas de cuerpo (`MAX_RESPONSE_BYTES`).
- **Modo Dual Clone Git / `.deb` y Continuidad `R2`:** Resuelve su raíz con `readlink -f`, guarda por defecto la caché de certificación en `${FLEET_SYNC_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/qa-11x-fleet-sync}/fleet-certification.json` (modo `0600`), soporta `--manifest <ruta>` externo escribible y re-ancla atómicamente `manifest_sha256` tras `rotate --apply` para que un `export-lock` inmediato emita `certified: true` conservando `certified_at` en `dist/fleet.lock.json` (`schema_version: "1.0"`).

---

## Inicio Rápido

### Requisitos previos
- Docker Engine disponible para el usuario actual no-root.
- Copias locales de los repositorios QA-11X objetivo que deseas auditar o rotar.

### Opcional: Instalar a Nivel de Sistema vía Launchpad PPA de Ubuntu

```bash
sudo add-apt-repository ppa:sinfallas/stuff
sudo apt update && sudo apt install qa-11x-fleet-sync
# Luego invoca `qa-11x-fleet-sync` en lugar de `./scripts/fleet-sync.sh`
```

### 1. Verificar todos los digests fijados (`~2–3s`, cero pulls)

Consulta la API OCI Registry v2 en vivo (peticiones `HEAD`, sin consumir cuota de pulls en Docker Hub) para las `47` imágenes declaradas en `fleet-manifest.json` (`23` `qa-11x` + `16` `third-party` + `8` `ops-11x`):

```bash
./scripts/fleet-sync.sh check [--group qa-11x|third-party|ops-11x] [--manifest <ruta>]
```

Clasifica cada entrada como:
- `OK` — El digest fijado resuelve y coincide con el tag multi-arch en vivo.
- `DRIFT_STALE` — El digest fijado aún resuelve, pero el tag avanzó a un digest más nuevo (riesgo inminente de recolección).
- `BROKEN_404` — El digest fijado ya no existe en el registro (rompe runners fríos).
- `ARCH_MISMATCH` — El manifiesto vivo perdió una plataforma requerida (`linux/amd64` o `linux/arm64`).

**Códigos de salida semánticos:** `0` = todo `OK`, `10` = `DRIFT_STALE` detectado, `20` = `BROKEN_404`, `ARCH_MISMATCH` o `ERROR`.

### 2. Certificar imágenes candidatas (`verify-contracts`)

Descarga **solo** los digests candidatos con cambios y valida cada imagen secuencialmente (`1` contenedor a la vez):
1. Ejecución no-root con UID arbitrario (`-u "$(id -u):$(id -g)" -e HOME=/tmp`).
2. *Runtime probes* declarativos desde `fleet-manifest.json` (binarios embebidos, banderas de opt-out de telemetría, invariantes ABI).
3. Escaneo de vulnerabilidades Trivy (`--scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format json`, fallando cerrado ante JSON corrupto o `> 0`).

```bash
./scripts/fleet-sync.sh verify-contracts --group qa-11x
```

Si falla cualquier contrato o compuerta Trivy, la promoción queda bloqueada **antes** de tocar cualquier archivo de repositorio.

### 3. Rotar digests certificados localmente (`rotate`)

Previsualiza los cambios primero (`--dry-run`, `:ro`) y luego aplícalos atómicamente (`--apply`, re-anclando `manifest_sha256` en la caché XDG bajo `R2`) sobre uno o más repositorios locales:

```bash
# Vista previa de cambios (solo-lectura, --network none)
./scripts/fleet-sync.sh rotate --dry-run \
  --repo ../qa-testing-blueprints \
  --repo ../qa-11x-lab \
  --repo ../qa-11x-website

# Aplicar rotaciones certificadas localmente (preserva CHANGELOG*.md y graphify-out/)
./scripts/fleet-sync.sh rotate --apply \
  --repo ../qa-testing-blueprints \
  --repo ../qa-11x-lab
```

Después de `--apply`, ejecuta tu certificación local normal (`make qa-all` / `certify`) y realiza un commit local.

### 4. Exportar lockfile determinista congelado (`export-lock`)

Genera un archivo determinista `dist/fleet.lock.json` (`schema_version: "1.0"`, conservando `certified: true` y `certified_at` inmediatamente tras `rotate --apply`) junto a `dist/fleet.lock.json.sha256` (y sidecar opcional `.hmac` con `FLEET_SIGNING_KEY`) consumido por `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters` y `qa-11x doctor --fleet-lock`:

```bash
./scripts/fleet-sync.sh export-lock --output dist/fleet.lock.json
```

---

## Catálogo Declarativo (`fleet-manifest.json`)

`fleet-manifest.json` (`schema_version: "1.0"`) es la Fuente Única de Verdad para las `47` imágenes fijadas alineadas con todos los repositorios activos de `docker-qa` más `qa-11x-hub` y `ops-11x` (`23` entradas `"group": "qa-11x"` con trazabilidad `"source_dir"` + `16` sidecars `"group": "third-party"` + `8` entradas `"group": "ops-11x"`). Snippet local opt-in post-build: [`docs/buildqa-hook.sh.example`](docs/buildqa-hook.sh.example).

---

## Arquitectura y Compuerta de Calidad (Standard QA-11X Enterprise)

- **Modelo de Arquitectura FINOS CALM:** [`architecture/qa-11x-fleet-sync.calm.json`](architecture/qa-11x-fleet-sync.calm.json)
- **Especificación EARS Activa:** [`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`](docs/specs/features/v020-fleet-lock-and-enterprise.spec.md)

Todas las pruebas, laboratorio embebido, mutación y análisis estáticos corren estrictamente dentro de Docker efímero no-root (`Rule Zero`):

```bash
make qa-lint             # ruff (CC <= 5), mypy --strict, radon Grado A, bandit, shellcheck -x, shfmt, 100755
make qa-unit             # pytest (>= 95% líneas y ramas) + BATS + kcov rootless (>= 95%)
make qa-lab              # laboratorio embebido offline (trimodal + mutantes, < 60s, Zero-Footprint)
make qa-mutation         # pruebas de mutación offline con mutmut (MSI >= 80%)
make verify-deb-payload  # verifica MANIFEST.json del payload manual Launchpad.net (cero .deb generados)
make qa-all              # verificación local completa (qa-lint + qa-unit)
```

---

## Mapa Oficial de los 10 Repositorios del Ecosistema QA-11X

| Rol | Repositorio | Propósito | Canal(es) de Distribución |
| :--- | :--- | :--- | :--- |
| **Plano de Control** | [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) | Orden global por olas (`ROADMAP`), contratos compartidos (`CONTRACTS`), changelog de suite y specs EARS cross-repo | Git (`DOCS_ONLY` gobernanza) |
| **Motor Central** | [`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x) *(local: `qa-testing-blueprints`)* | Blueprints Estándar QA-11X (`15` stacks), `13` skills modulares, `20` tools MCP canónicas y `14` comandos CLI | `npmjs` (`@sinfallas/mcp-qa-11x`) + MCP Registry |
| **Portal Público** | [`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website) | Portal oficial unificado de usuario final para toda la suite QA-11X (SSG bilingüe, `/ecosystem/`, `/benchmarks/`, `llms.txt`) | Cloudflare Pages (`https://qa-11x.tecnoconsultores.net/`) |
| **Laboratorio Ground-Truth** | [`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab) | Banco de pruebas multi-stack, ejecutor A/B opt-in (`benchmarks/agentic/`) y E2E encadenado de 9 repos (`E2E-01`/`E2E-02`) | Clone Git local + Docker Regla Cero |
| **Operaciones de Flota** | [`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync) | Verificador OCI local, certificador de contratos runtime y rotador atómico `@sha256:` (`47` imágenes) | Launchpad PPA (`ppa:sinfallas/stuff`) + clone Git aparte |
| **Adaptadores CI** | [`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters) | Plantillas CI solo-verificación para GitLab CI Components, Azure DevOps, Bitbucket y Forgejo/Gitea | Referencia Git/SHA-40 (GitHub directo + mirror GitLab) |
| **Cumplimiento** | [`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle) | Empaquetador determinista sin código fuente de evidencias NIST OSCAL 1.1.3, matriz de trazabilidad e in-toto/SLSA | Launchpad PPA (`ppa:sinfallas/stuff`) + clone Git aparte |
| **Hub de Gobernanza** | [`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub) | Portal self-hosted multi-tenant FastAPI + PG17 RLS + WORM + KeyDB + Vue 3 (cero subida de código fuente) | Docker Compose + Docker Hub (`sinfallas/qa-11x-hub-{api,web}`) |
| **Estudio Visual** | [`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui) | MCP App `SEP-1865` estrictamente solo-lectura en archivo único (`< 2 MiB`, `1` tool modelo) para Antigravity, VS Code y hosts MCP | `npmjs` (`@sinfallas/qa-11x-ui`) + MCP Registry |
| **Benchmarks** | [`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench) | Validador estadístico `$0` offline (`pass^k`, IC bootstrap), registro versionado y generador de `dist/leaderboard.json` | Clone Git local + alimenta `qa-11x-website` |

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md), [`TESTING.es.md`](TESTING.es.md), [`ROADMAP.es.md`](ROADMAP.es.md) y [`CHANGELOG.es.md`](CHANGELOG.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir nuestro [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.es.md`](SECURITY.es.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Consulta [`LICENSE`](LICENSE) para más detalles.
