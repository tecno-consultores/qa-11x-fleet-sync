<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `qa-11x-fleet-sync`

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](TESTING.md) · **Español (Espejo 1:1)**

- **Tier QA-11X:** `enterprise` (`.qa-11x.json` v3, `roadmapPolicy: "living"`)
- **Stacks:** `python` (stdlib puro Python 3.15, `dependencies = []`) + `bash-scripts`
- **Arquitectura y Spec:** [`architecture/qa-11x-fleet-sync.calm.json`](architecture/qa-11x-fleet-sync.calm.json) · [`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`](docs/specs/features/v020-fleet-lock-and-enterprise.spec.md)
- **Rule Zero:** Todo linter, verificador de tipos, escáner de seguridad, suite unitaria, laboratorio embebido y compuerta de mutación corre dentro de contenedores Docker efímeros no-root (`--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`), serializados 1 contenedor a la vez (`QA_MAX_CONCURRENT_CONTAINERS=1`), con cero montaje de `/var/run/docker.sock`.

## Comandos de Verificación

| Etapa | Comando | Servicio Docker | Compuerta |
| :--- | :--- | :--- | :--- |
| Lint y Análisis Estático | `make qa-lint` | `qa-python` + `qa-bash` | Ruff (`CC <= 5`, `max-args <= 4`), `mypy --strict`, Radon Grado A (`CC <= 5`, `MI >= A`), Bandit 0 hallazgos, `shellcheck -x`, `shfmt -i 2 -ci -d`, modo `100755` |
| Suite Unitaria Python | `make qa-unit` | `qa-python` | `pytest --cov=src/fleet_sync --cov-branch --cov-fail-under=95` (incl. `test___main__.unit.py`, trazabilidad `REQ-001`..`REQ-007`) |
| Suite Unitaria Bash | `make qa-bats` | `qa-bash` | BATS-core + `kcov` rootless `>= 95%` (`.agents/.cache/coverage/bash.xml`, symlink `readlink -f`, caché XDG, `--manifest` externo) |
| Laboratorio Embebido Offline | `make qa-lab` | `qa-python` (`--network none`) | `tests/lab/verify_lab.py` — Virgen, Nominal (`R2`), Degradado y Mutantes Negativos (`SEC-PATH-01`, digest truncado, SSRF Pre-DNS/redirección y respuesta sobredimensionada), `< 60s`, Zero-Footprint |
| Pruebas de Mutación | `make qa-mutation` | `qa-python` (`--network none`) | `mutmut` offline en `/tmp` aislado exigiendo `MSI >= 80.0%` |
| Pipeline Local Completo | `make qa-all` | `qa-python` + `qa-bash` | `qa-lint` + `qa-unit` secuenciales |
| Verificación de Payload `.deb` Launchpad | `make verify-deb-payload` | `qa-python` (`--network none`) | Verificación stdlib puro Python 3.15 de `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json` (modos `0755`/`0644` disco y git, `manual-launchpad-ppa-only`, cero `.deb` construidos) |
| Verificación OCI en Vivo | `./scripts/fleet-sync.sh check` | `qa-python` (HEAD/GET en línea) | Consulta OCI Registry v2 real sobre las `53` entradas del manifiesto (`0` `BROKEN_404`) |
| Limpieza Segura de Caché | `make qa-clean` | `alpine:3.21` | Purga cachés técnicas Nivel-1 (`mutants`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`); preserva reportes e imágenes Docker |

## Tablero Verificado (`v1.1.0` Ola 5)

| Suite / Compuerta | Resultado Verificado | Umbral |
| :--- | :--- | :---: |
| Análisis Estático (`make qa-lint`) | `20` archivos Python limpios (`ruff`, `mypy --strict`, Radon Grado A CC/MI, Bandit `0`), `shellcheck`/`shfmt` `0`, `100755` | `0` errores |
| Suite Unitaria Python (`make qa-unit`) | `98/98` aprobadas · **`99.53%`** cobertura de líneas y ramas (`cosign.py`, `cert_cache.py` y `lockfile.py` `100%`) | `>= 95.0%` |
| Suite Unitaria Bash (`make qa-bats`) | `11/11` BATS aprobadas · **`99.39%`** cobertura `kcov` rootless (`324/326`) | `>= 95.0%` |
| Laboratorio Embebido Offline (`make qa-lab`) | Virgen + Nominal (`R2` + sidecar `.sha256`/Cosign roundtrip y manipulación) + Degradado + Mutantes · **`0.44s`** · Zero-Footprint | `< 60s` |
| Pruebas de Mutación (`make qa-mutation`) | **`82.51%`** MSI (`>= 80.0%`) | `>= 80.0%` |
| Payload Debian Listo (`make verify-deb-payload`, PPA manual Launchpad.net) | `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json` verificado (`14` archivos, `0755`/`0644`, `0` `.deb` construidos) | `0` errores |
| Arquitectura, Spec y Seguridad | FINOS CALM `1.2` (`1.1.0`), `53` imágenes en catálogo (`29` `qa-11x` incl. `base-c-cpp:{15,14,13}` y `base-linux-kernel:{15,14,13}` + `16` `third-party` + `8` `ops-11x`), `0` hallazgos STIG/OWASP | `0` bloqueos |

## Umbrales Mínimos

- **Cobertura Unitaria Python:** `>= 95.0%` en líneas y ramas (`src/fleet_sync`, incluyendo `__main__.py`).
- **Cobertura Bash (`kcov`):** `>= 95.0%` en líneas (`scripts/fleet-sync.sh`).
- **Pruebas de Mutación (`mutmut`):** `>= 80.0%` MSI offline (`make qa-mutation`).
- **Laboratorio Embebido Offline:** `100%` verde sobre fixtures trimodales y mutantes negativos en `< 60s` con Zero-Footprint (`make qa-lab`).
- **Complejidad y Tipado:** `CC <= 5` (Ruff `C901` + Radon Grado A), `max-args <= 4`, `mypy --strict` `0` errores.
- **Seguridad y Gobernanza:** Bandit `0` hallazgos, `audit_security_stig_owasp` `0` hallazgos `CRITICAL`/`HIGH`, compuerta Trivy `HIGH/CRITICAL = 0`, FINOS CALM `1.2` válido y `verify_spec_conformance.py` `0` bloqueos.
