<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🛡️ Estrategia de Pruebas y Tablero (`TESTING.es.md`) — `qa-11x-fleet-sync` (`v0.1.0`)

- **Tier QA-11X:** `standard`
- **Stacks:** `python` (stdlib puro Python 3.15) + `bash-scripts`
- **Rule Zero:** Todo linter, verificador de tipos, escáner de seguridad y prueba corre dentro de contenedores Docker efímeros no-root (`--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`), serializados 1 contenedor a la vez (`QA_MAX_CONCURRENT_CONTAINERS=1`).

## Comandos de Verificación

| Etapa | Comando | Servicio Docker | Compuerta |
| :--- | :--- | :--- | :--- |
| Lint y Análisis Estático | `make qa-lint` | `qa-python` + `qa-bash` | Ruff (`CC <= 5`), `mypy --strict`, Radon Grado A, Bandit 0 hallazgos, `shellcheck -x`, `shfmt -i 2 -ci -d`, modo `100755` |
| Suite Unitaria Python | `make qa-unit` | `qa-python` | `pytest --cov=src/fleet_sync --cov-branch --cov-fail-under=95` (mocks/fixtures trimodales offline) |
| Suite Unitaria Bash | `make qa-bats` | `qa-bash` | BATS-core + `kcov` rootless `>= 95%` (`.agents/.cache/coverage/bash.xml`) |
| Pipeline Local Completo | `make qa-all` | `qa-python` + `qa-bash` | `qa-lint` + `qa-unit` secuenciales |
| Verificación OCI en Vivo | `./scripts/fleet-sync.sh check` | `qa-python` (HEAD/GET en línea) | Consulta OCI Registry v2 real sobre las 32 entradas del manifiesto (`0` `BROKEN_404`) |
| Limpieza Segura de Caché | `make qa-clean` | `alpine:3.21` | Purga cachés técnicas Nivel-1; preserva reportes e imágenes Docker |

## Umbrales Mínimos

- **Cobertura Unitaria Python:** `>= 95.0%` en líneas y ramas (`src/fleet_sync`).
- **Cobertura Bash (`kcov`):** `>= 95.0%` en líneas (`scripts/fleet-sync.sh`).
- **Complejidad y Tipado:** `CC <= 5` (Ruff `C901` + Radon Grado A), `max-args <= 4`, `mypy --strict` `0` errores.
- **Seguridad:** Bandit `0` hallazgos, `audit_security_stig_owasp` `0` hallazgos `CRITICAL`/`HIGH`, compuerta Trivy `HIGH/CRITICAL = 0`.
