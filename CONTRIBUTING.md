<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contributing to `qa-11x-fleet-sync`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](CONTRIBUTING.es.md)

Thank you for contributing to **`qa-11x-fleet-sync`** (`tecno-consultores/qa-11x-fleet-sync`), the local-first OCI digest verifier, runtime contract certifier, and atomic `@sha256:` rotator for the QA-11X container fleet.

---

## 1. Repository Invariants & AI Agent Directives

- **Pure Python 3.15 Stdlib Engine (`src/fleet_sync/`):** Keep zero third-party runtime dependencies, `mypy --strict`, Ruff `C901 <= 5`, and `>= 95%` line & branch coverage.
- **Zero `docker.sock` & Fail-Closed Rotation:** Never mount `/var/run/docker.sock` inside any container. `scripts/fleet-sync.sh` orchestrates `verify-contracts` sequentially on the host (`QA_MAX_CONCURRENT_CONTAINERS=1`), and `rotate --apply` promotes only digests recorded as `PASSED` in `.agents/.cache/fleet-certification.json` under `SEC-PATH-01` containment.
- **Executable Script Mode (`QA-GIT-MODE-01`):** Keep every `scripts/*.sh` entrypoint executable (`+x` on disk and `100755` in Git).
- **AI Coding Agents:** Autonomous agents must follow [AGENTS.md](AGENTS.md) and coordinate `dist/fleet.lock.json` contracts with `tecno-consultores/qa-11x-ecosystem`.

## 2. How to Propose Changes

1. **Spec Before Code (SDD / EARS):** Non-trivial features require an approved EARS specification (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) before implementation; cross-repo changes coordinate with `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-Evolve Tests (`QA-TEST-SYNC-01`):** Update Python unit tests (`>= 95%` line & branch coverage) and BATS + rootless `kcov` suites alongside every engine, manifest, or wrapper change.
3. **Bilingual Documentation Parity:** Keep [README.md](README.md), [CHANGELOG.md](CHANGELOG.md), [ROADMAP.md](ROADMAP.md), and [TESTING.md](TESTING.md) synchronized with their 1:1 Spanish mirrors (`*.es.md`), with zero broken links and zero hardcoded host paths (`SEC-06`).
4. **Local Sovereignty (`QA-GIT-GATE-01`):** Use Conventional Commits in English (`feat(fleet): ...`, `fix(rotator): ...`, `docs(fleet): ...`). CI must remain strictly verification-only; never add auto-push or publish workflows.

## 3. Mandatory Offline Validation (Rule Zero)

Run all linters, unit tests, and BATS suites inside non-root ephemeral Docker (`--rm --restart=no --network none --cap-drop=ALL`, serialized `QA_MAX_CONCURRENT_CONTAINERS=1`), as documented in [TESTING.md](TESTING.md):

```bash
make qa-all
make qa-bats
make clean
```

## 4. Code of Conduct & Security

- All participants must abide by our [Code of Conduct](CODE_OF_CONDUCT.md).
- Report security issues privately following [SECURITY.md](SECURITY.md) rather than opening public issues.
