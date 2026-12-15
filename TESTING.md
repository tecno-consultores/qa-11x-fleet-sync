<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🛡️ Testing Strategy & Scoreboard (`TESTING.md`) — `qa-11x-fleet-sync`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](TESTING.es.md)

- **QA-11X Tier:** `enterprise` (`.qa-11x.json` v3, `roadmapPolicy: "living"`)
- **Stacks:** `python` (pure Python 3.15 stdlib, `dependencies = []`) + `bash-scripts`
- **Architecture & Spec:** [`architecture/qa-11x-fleet-sync.calm.json`](architecture/qa-11x-fleet-sync.calm.json) · [`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`](docs/specs/features/v020-fleet-lock-and-enterprise.spec.md)
- **Rule Zero:** Every linter, typechecker, security scanner, unit suite, embedded lab, and mutation gate runs inside non-root ephemeral Docker containers (`--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`), serialized 1 container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`), with zero `/var/run/docker.sock` mounting.

## Verification Commands

| Stage | Command | Container Service | Gate |
| :--- | :--- | :--- | :--- |
| Lint & Static Analysis | `make qa-lint` | `qa-python` + `qa-bash` | Ruff (`CC <= 5`, `max-args <= 4`), `mypy --strict`, Radon Grade A (`CC <= 5`, `MI >= A`), Bandit 0 findings, `shellcheck -x`, `shfmt -i 2 -ci -d`, `100755` executable mode |
| Python Unit Suite | `make qa-unit` | `qa-python` | `pytest --cov=src/fleet_sync --cov-branch --cov-fail-under=95` (incl. `test___main__.unit.py`, `REQ-001`..`REQ-007` traceability) |
| Bash Unit Suite | `make qa-bats` | `qa-bash` | BATS-core + rootless `kcov >= 95%` (`.agents/.cache/coverage/bash.xml`, symlink `readlink -f`, XDG cache, external `--manifest`) |
| Embedded Offline Lab | `make qa-lab` | `qa-python` (`--network none`) | `tests/lab/verify_lab.py` — Virgin, Nominal (`R2`), Degraded & Negative Mutants (`SEC-PATH-01`, truncated digest, SSRF/redirect), `< 60s`, Zero-Footprint |
| Mutation Testing | `make qa-mutation` | `qa-python` (`--network none`) | Offline `mutmut` in isolated `/tmp` workspace enforcing `MSI >= 80.0%` |
| Full Local Pipeline | `make qa-all` | `qa-python` + `qa-bash` | Sequential `qa-lint` + `qa-unit` |
| Local `.deb` Packaging | `make build-deb` | `qa-python` + `qa-bash` | Builds `dist/qa-11x-fleet-sync_1.0.0_all.deb` + `SHA256SUMS` and runs offline extraction + `readlink -f` `--help` smoke |
| Live OCI Verification | `./scripts/fleet-sync.sh check` | `qa-python` (online HEAD/GET) | Real OCI Registry v2 check across all `35` manifest entries (`0` `BROKEN_404`) |
| Safe Cache Cleanup | `make qa-clean` | `alpine:3.21` | Removes Level-1 technical caches (`mutants`, `.pytest_cache`, `.mypy_cache`, `.ruff_cache`); preserves reports and Docker images |

## Verified Scoreboard (`v1.0.0` Wave 3)

| Suite / Gate | Verified Result | Threshold |
| :--- | :--- | :---: |
| Static Analysis (`make qa-lint`) | `18` Python files clean (`ruff`, `mypy --strict`, Radon Grade A CC/MI, Bandit `0`), `shellcheck`/`shfmt` `0`, `100755` | `0` errors |
| Python Unit Suite (`make qa-unit`) | `96/96` passed · **`99.47%`** line & branch coverage (`cert_cache.py` & `lockfile.py` `100%`) | `>= 95.0%` |
| Bash Unit Suite (`make qa-bats`) | `10/10` BATS passed · **`99.20%`** rootless `kcov` coverage (`248/250`) | `>= 95.0%` |
| Embedded Offline Lab (`make qa-lab`) | Virgin + Nominal (`R2` + `.sha256` sidecar/tamper) + Degraded + Mutants · **`< 1s`** · Zero-Footprint | `< 60s` |
| Mutation Testing (`make qa-mutation`) | **`82.51%`** MSI (`2274` killed / `482` survived / `0` timeout) | `>= 80.0%` |
| Local `.deb` Packaging (`make build-deb`) | `qa-11x-fleet-sync_1.0.0_all.deb` + `SHA256SUMS` + offline extraction smoke `PASS` | `0` errors |
| Architecture, Spec & Security | FINOS CALM `1.2` (`1.0.0`), `35` catalog images, `0` STIG/OWASP findings | `0` blockers |

## Minimum Thresholds

- **Python Unit Coverage:** `>= 95.0%` lines and branches (`src/fleet_sync`, including `__main__.py`).
- **Bash Coverage (`kcov`):** `>= 95.0%` lines (`scripts/fleet-sync.sh`).
- **Mutation Testing (`mutmut`):** `>= 80.0%` MSI offline (`make qa-mutation`).
- **Embedded Offline Lab:** `100%` pass across trimodal fixtures & negative mutants in `< 60s` with Zero-Footprint (`make qa-lab`).
- **Complexity & Typing:** `CC <= 5` (Ruff `C901` + Radon Grade A), `max-args <= 4`, `mypy --strict` `0` errors.
- **Security & Governance:** Bandit `0` findings, `audit_security_stig_owasp` `0` `CRITICAL`/`HIGH` findings, Trivy image gate `HIGH/CRITICAL = 0`, valid FINOS CALM `1.2`, and `verify_spec_conformance.py` `0` blockers.
