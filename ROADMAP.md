<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Master Living Roadmap (`ROADMAP.md`) — `qa-11x-fleet-sync`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** `qa-11x-fleet-sync` (`tecno-consultores/qa-11x-fleet-sync`)  
**Architecture:** Pure Python 3.15 stdlib OCI engine + Rule Zero host Bash wrapper (`0` `docker.sock`, `100%` local sovereignty)

> **LIVING ROADMAP POLICY (Pattern A — Standard QA-11X):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so maintainers and AI agents see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize deliverables under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) (and [`CHANGELOG.es.md`](CHANGELOG.es.md)) and graduate it out of `ROADMAP.{md,es.md}`.
> 3. **Delivered History (`v0.1.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md) and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope & Target Release | Priority | Status | Progress |
| :--- | :--- | :---: | :---: | :---: |
| **Milestone 1** | `v0.2.0` — `docker-qa` Fleet Alignment, Group Filtering & Mutation Gate | High | 🚧 In Progress | `50%` |
| **Milestone 2** | `v0.3.0` — Full `docker-bake.hcl` Matrix & Local `docker-qa` Source Audit | High | ⏳ Pending | `0%` |
| **Milestone 3** | `v0.4.0` — Lockfile Attestation, Offline Trivy Cache & Multi-Repo Diff Reports | Medium | ⏳ Pending | `0%` |
| **Milestone 4** | `v1.0.0` — Local `buildqa.sh` Handoff & `qa-11x doctor` Integration | Medium | ⏳ Pending | `0%` |

---

## 🚧 Milestone 1: `v0.2.0` — `docker-qa` Fleet Alignment, Group Filtering & Mutation Gate

- [x] Align `fleet-manifest.json` with the **12 active `docker-qa` source repositories** (`base-bash-qa`, `base-dotnet`, `base-go`, `base-java`, `base-mobile-appium`, `base-node-ionic`, `basephpcomposer`, `base-pyhton-uv`, `base-rust`, `flutter-builder` [`base-flutter`, `flutter-debug`, `flutter-builder`], `karate-labs-docker`, `remote-graphify`), retiring `base-python-poetry` from the first-party fleet.
- [x] Separate catalog entries by `"group"` (`"qa-11x"` vs `"third-party"`), attach `"source_dir"` provenance to every `qa-11x` image, and expose `--group` across `check`, `plan-contracts`, `verify-contracts`, and `export-lock`.
- [ ] Add dedicated `tests/test___main__.unit.py` and `make qa-mutation` (`mutmut >= 80%` MSI) to close remaining `audit_test_pyramid_gaps` layers.
- [ ] Execute first live certified rotation (`./scripts/fleet-sync.sh verify-contracts --group qa-11x` → `rotate --apply`) across sibling QA-11X repositories (`qa-testing-blueprints`, `qa-11x-lab`, `qa-11x-website`).

## ⏳ Milestone 2: `v0.3.0` — Full `docker-bake.hcl` Matrix & Local `docker-qa` Source Audit

- [ ] Add `audit-sources --docker-qa-dir <path>` command to cross-check local `docker-qa/*/docker-bake.hcl` targets and `buildqa.sh` paths against `fleet-manifest.json` (detecting missing directories, broken paths, or unpinned tags).
- [ ] Support opt-in secondary LTS/version matrices declared in `docker-bake.hcl` (Python `3.11–3.14`, Node `22/24`, PHP `8.2–8.4`) under a dedicated `--include-matrix` profile without slowing default `check`.
- [ ] Validate `README.md` / `TESTING.md` / `stackRegistry.ts` digest parity rules directly in `rotate --dry-run --strict`.

## ⏳ Milestone 3: `v0.4.0` — Lockfile Attestation, Offline Trivy Cache & Multi-Repo Diff Reports

- [ ] Emit deterministic SHA-256 / optional HMAC attestation sidecar (`fleet.lock.json.sha256` / Cosign verification metadata) during `export-lock`.
- [ ] Support persistent read-write Trivy DB cache (`--trivy-cache-dir` + `--offline-trivy-db`) so sequential `verify-contracts` runs avoid redundant DB downloads.
- [ ] Add `--report-md <path>` to `rotate --dry-run` / `check` for human-reviewable multi-repo change summaries before local commits.

## ⏳ Milestone 4: `v1.0.0` — Local `buildqa.sh` Handoff & `qa-11x doctor` Integration

- [ ] Provide an opt-in local post-build snippet for `docker-qa/buildqa.sh` that triggers `./scripts/fleet-sync.sh check --group qa-11x && ./scripts/fleet-sync.sh verify-contracts --group qa-11x` after local multi-arch builds (strictly local, zero auto-push).
- [ ] Integrate `fleet.lock.json` schema verification into `@sinfallas/mcp-qa-11x` (`qa-11x doctor` / `inspect_project_config`) to warn consumer repositories whenever pinned digests diverge or approach registry retirement.
- [ ] Tag and certify `v1.0.0` with `100%` QA-11X applicable pyramid score (`>= 95%` line+branch coverage, `>= 80%` MSI, `0` STIG/OWASP findings).
