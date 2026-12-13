<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `qa-11x-fleet-sync` (`v0.1.0`)

- **QA-11X Tier:** `standard`
- **Stacks:** `python` (Python 3.15 stdlib only) + `bash-scripts`
- **Rule Zero:** Every linter, typechecker, security scanner, and test runs inside non-root ephemeral Docker containers (`--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`), serialized 1 container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`).

## Verification Commands

| Stage | Command | Container Service | Gate |
| :--- | :--- | :--- | :--- |
| Lint & Static Analysis | `make qa-lint` | `qa-python` + `qa-bash` | Ruff (`CC <= 5`), `mypy --strict`, Radon Grade A, Bandit 0 findings, `shellcheck -x`, `shfmt -i 2 -ci -d`, `100755` executable mode |
| Python Unit Suite | `make qa-unit` | `qa-python` | `pytest --cov=src/fleet_sync --cov-branch --cov-fail-under=95` (offline trimodal mocks/fixtures) |
| Bash Unit Suite | `make qa-bats` | `qa-bash` | BATS-core + rootless `kcov >= 95%` (`.agents/.cache/coverage/bash.xml`) |
| Full Local Pipeline | `make qa-all` | `qa-python` + `qa-bash` | Sequential `qa-lint` + `qa-unit` |
| Live OCI Verification | `./scripts/fleet-sync.sh check` | `qa-python` (online HEAD/GET) | Real OCI Registry v2 check across all 32 manifest entries (`0` `BROKEN_404`) |
| Safe Cache Cleanup | `make qa-clean` | `alpine:3.21` | Removes Level-1 technical caches; preserves reports and Docker images |

## Minimum Thresholds

- **Python Unit Coverage:** `>= 95.0%` lines and branches (`src/fleet_sync`).
- **Bash Coverage (`kcov`):** `>= 95.0%` lines (`scripts/fleet-sync.sh`).
- **Complexity & Typing:** `CC <= 5` (Ruff `C901` + Radon Grade A), `max-args <= 4`, `mypy --strict` `0` errors.
- **Security:** Bandit `0` findings, `audit_security_stig_owasp` `0` `CRITICAL`/`HIGH` findings, Trivy image gate `HIGH/CRITICAL = 0`.
