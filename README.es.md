<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-fleet-sync`

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Python 3.15 stdlib](https://img.shields.io/badge/Python-3.15_stdlib-22d3ee.svg)](pyproject.toml)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero-y-soberanía-local)
[![QA-11X Ecosystem](https://img.shields.io/badge/Ecosystem-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x)

**Verificador local-first de digests OCI, certificador de contratos en tiempo de ejecución y rotador atómico de `@sha256:` para la flota de contenedores Docker de [QA-11X](https://github.com/tecno-consultores/qa-11x).**

`qa-11x-fleet-sync` previene fallos de `404 not found` en runners fríos y regresiones silenciosas de runtime a través de espacios de trabajo multi-repo QA-11X (`qa-11x`, `qa-11x-lab`, `qa-11x-website` y repositorios consumidores) cada vez que se reconstruyen imágenes base (`sinfallas/*`) o sidecars de terceros.

---

## Por qué existe esta herramienta

Fijar imágenes Docker por digest OCI multi-arquitectura (`@sha256:...`) es obligatorio para seguridad de cadena de suministro, pero introduce dos riesgos operativos recurrentes al actualizar imágenes base:

1. **Digests retirados (`404 Not Found`):** Las imágenes en caché local ocultan el borrado del manifiesto en el registro hasta que un runner CI frío o una estación limpia falla al descargar.
2. **Deriva de runtime con ruptura:** Las reconstrucciones endurecidas pueden cambiar herramientas embebidas (por ejemplo, bloquear `npm`/`npx` en favor de `pnpm`, o actualizar `opentelemetry-sdk` en imágenes Python).

`qa-11x-fleet-sync` impone un flujo local estricto **Check → Verify Contracts → Rotate** para que un digest **nunca** se promueva sin pasar primero plataformas multi-arch, *runtime probes* y compuerta de seguridad Trivy (`HIGH/CRITICAL = 0`).

---

## Rule Zero y Soberanía Local

- **Control 100% local (`QA-GIT-GATE-01`):** Sin GitHub Actions de despliegue remoto, sin bots automáticos de PR y sin `git push` automático. GitHub Actions ejecuta exclusivamente pruebas y linters en modo solo-lectura. Cada rotación, commit y push permanece bajo control explícito del operador local.
- **Cero contaminación del host (`Rule Zero`):** Solo requiere Docker Engine en el host (sin Python, `pip`, `node`, `jq` ni `make` en el host).
- **Cero montaje de `docker.sock`:** `check`, `rotate` y `export-lock` corren en contenedores efímeros `--cap-drop=ALL --read-only`; `verify-contracts` se orquesta desde el wrapper Bash del host lanzando **1 contenedor efímero no-root a la vez** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`).
- **Cero dependencias externas de Python:** Biblioteca estándar pura de Python 3.15 (`urllib.request`, `concurrent.futures`, `json`, `re`, `pathlib`, `hashlib`).

---

## Inicio Rápido

### Requisitos previos
- Docker Engine disponible para el usuario actual no-root.
- Copias locales de los repositorios QA-11X objetivo que deseas auditar o rotar.

### 1. Verificar todos los digests fijados (`~2–3s`, cero pulls)

Consulta la API OCI Registry v2 en vivo (peticiones `HEAD`, sin consumir cuota de pulls en Docker Hub) para cada imagen declarada en `fleet-manifest.json`:

```bash
./scripts/fleet-sync.sh check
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
./scripts/fleet-sync.sh verify-contracts
```

Si falla cualquier contrato o compuerta Trivy, la promoción queda bloqueada **antes** de tocar cualquier archivo de repositorio.

### 3. Rotar digests certificados localmente (`rotate`)

Previsualiza los cambios primero (`--dry-run`) y luego aplícalos atómicamente (`--apply`) sobre uno o más repositorios locales:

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

### 4. Exportar lockfile determinista (`export-lock`)

Genera un archivo determinista `fleet.lock.json` con resumen SHA-256 verificable por repositorios consumidores o `qa-11x doctor`:

```bash
./scripts/fleet-sync.sh export-lock --output dist/fleet.lock.json
```

---

## Catálogo Declarativo (`fleet-manifest.json`)

`fleet-manifest.json` (`schema_version: "1.0"`) es la Fuente Única de Verdad para las 32 imágenes fijadas vigentes (`16` referencias `sinfallas/*` + `16` sidecars de terceros), incluyendo `required_platforms`, `require_non_root`, `trivy_gate`, `short_prefix_patterns` opcionales y `runtime_probes` declarativos.

---

## Compuerta de Calidad (Standard QA-11X)

Todas las pruebas y análisis estáticos corren estrictamente dentro de Docker efímero no-root (`Rule Zero`):

```bash
make qa-lint   # ruff (CC <= 5), mypy --strict, radon, bandit, shellcheck -x, shfmt
make qa-unit   # pytest (>= 95% líneas y ramas) + BATS + kcov (>= 95%)
make qa-all    # Verificación local completa
```

---

## Ecosistema

- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Blueprints Standard QA-11X, skills y servidor MCP `@sinfallas/mcp-qa-11x`.
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Banco de pruebas Ground-Truth multi-stack.
- **[`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)** — Portal oficial bilingüe de documentación (`https://qa-11x.tecnoconsultores.net/`).

---

## Contribución y Comunidad

- Lee [`CONTRIBUTING.es.md`](CONTRIBUTING.es.md) antes de proponer cambios o ejecutar validaciones locales.
- Todas las personas participantes deben cumplir nuestro [`CODE_OF_CONDUCT.es.md`](CODE_OF_CONDUCT.es.md) y reportar vulnerabilidades de forma privada mediante [`SECURITY.es.md`](SECURITY.es.md).

---

## Licencia

Licencia MIT — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). Consulta [`LICENSE`](LICENSE) para más detalles.
