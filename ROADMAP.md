<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🗺️ Master Living Roadmap (`ROADMAP.md`) — `qa-11x-fleet-sync`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](ROADMAP.es.md)

**Project:** `qa-11x-fleet-sync` (`tecno-consultores/qa-11x-fleet-sync`)  
**Ecosystem Control Plane:** [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem)  
**Architecture:** Pure Python 3.15 stdlib OCI engine (`dependencies = []`) + Rule Zero host Bash wrapper (`0` `docker.sock`, `100%` local sovereignty under `QA-GIT-GATE-01`)

> **LIVING ROADMAP POLICY (Pattern A — Standard QA-11X):**
> 1. This file tracks **only active (`🚧 In Progress`) and planned (`⏳ Pending`) milestones** so maintainers and AI agents see current priorities without historical token bloat.
> 2. Once a milestone reaches `100%`, summarize deliverables under `## [Unreleased]` in [`CHANGELOG.md`](CHANGELOG.md) (and mirror in `CHANGELOG.es.md`) and graduate it out of `ROADMAP.{md,es.md}`.
> 3. **Delivered History (`v0.1.0`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope, Target Release, Wave & Dependencies | Priority & Verifiable Exit Criteria | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Milestone 1** | `v0.2.0` (**Wave 1**, deps: none) — `docker-qa` Alignment, `R2` Lockfile Fix, SSRF Hardening, Enterprise Governance, Dual-Mode `.deb` Readiness & Embedded Lab | **High** · `make qa-all`, `make qa-mutation` (`>= 80%` MSI), `make qa-lab` (`< 60s` offline), `R2` post-`rotate` lockfile `certified: true`, `tier: "enterprise"` | 🚧 In Progress | `20%` |
| **Milestone 2** | `v0.3.0` (**Wave 2**, deps: Milestone 1) — Offline Trivy Cache, `docker-bake.hcl` Source Audit, `.deb` Packaging & Hub Fleet Entries | **High** · Offline Trivy tarball scan (`--network none --read-only`), `audit-sources`, `rotate --dry-run --strict` & `make build-deb` green | ⏳ Pending | `0%` |
| **Milestone 3** | `v1.0.0` (**Wave 3**, deps: Milestone 2 + `qa-testing-blueprints` M44 + `qa-11x-lab` E2E) — Signed Lockfile Sidecar, `buildqa.sh` Hook & Ecosystem Certification | **Medium** · `fleet.lock.json` v1.0 certified in `qa-11x-lab` `E2E-01`/`E2E-02`, `>= 95%` cov, `>= 80%` MSI, `0` STIG/OWASP findings | ⏳ Pending | `0%` |

---

## 🚧 Milestone 1: `v0.2.0` — `docker-qa` Alignment, `R2` Lockfile Fix, SSRF Hardening, Enterprise Governance, Dual-Mode `.deb` Readiness & Embedded Lab

- [x] Align `fleet-manifest.json` with the **12 active `docker-qa` source repositories** (`17` `qa-11x` entries including `sinfallas/flutter-debug:3.50` and `sinfallas/flutter-builder:latest`, retiring `base-python-poetry`, plus `16` `third-party` sidecars = `33` entries total).
- [x] Separate catalog entries by `"group"` (`"qa-11x"` vs `"third-party"`), attach `"source_dir"` provenance to every `qa-11x` image, and expose `--group` across `check`, `plan-contracts`, `verify-contracts`, and `export-lock`.
- [ ] Fix post-`rotate --apply` certification invalidation (`R2` regression): re-anchor `manifest_sha256` in `.agents/.cache/fleet-certification.json` when `rotator.py` updates `fleet-manifest.json` so an immediate `export-lock` preserves `certified: true` and `certified_at` in `dist/fleet.lock.json`.
- [ ] Freeze `dist/fleet.lock.json` (`schema_version: "1.0"`) as the ecosystem Single Source of Truth (`manifest_sha256`, `certified_at`, `images[{id, group, repo, tag, digest, platforms, certified, source_dir?}]`) consumed by `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`, and opt-in `qa-11x doctor`.
- [ ] Harden `src/fleet_sync/oci_client.py` and `src/fleet_sync/rotator.py` (stdlib-only): strip `Authorization` headers on cross-host HTTPS redirects in `_HttpsOnlyRedirectHandler`, reject private/link-local IP hosts (`RFC1918`, `169.254.169.254`) on `WWW-Authenticate` `realm` URLs, and prevent silent `git ls-files` fallback caused by `safe.directory` ownership mismatches.
- [ ] Add dedicated `tests/test___main__.unit.py` and `make qa-mutation` (`mutmut >= 80%` MSI) to close remaining `audit_test_pyramid_gaps` layers.
- [ ] Build the embedded offline laboratory under `tests/lab/` (`fixtures/{virgin,nominal,degraded}`, adversarial mutants, `verify_lab.py`) and wire `make qa-lab` (`< 60s`, `--network none`, Zero-Footprint, covering `R2`).
- [ ] Execute the first live certified rotation (`./scripts/fleet-sync.sh verify-contracts --group qa-11x` → `rotate --apply`) across sibling QA-11X repositories (`qa-testing-blueprints`, `qa-11x-lab`, `qa-11x-website`).
- [ ] Author `APPROVED` EARS feature specification (`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`), upgrade `.qa-11x.json` to `tier: "enterprise"`, synchronize the unified `10`-repo Ecosystem block (`tecno-consultores/*`) in `README.{md,es.md}`, and add a prominent top callout in `README.{md,es.md}` clarifying the standalone usage model (cloned separately or installed via `.deb`, never vendored into user repositories, zero PyPI install, never baked into `sinfallas/base-python-uv:3.15` to avoid circular dependency, executed via `./scripts/fleet-sync.sh <cmd> --repo <path>`).
- [ ] Refactor default certification cache storage to `${XDG_CACHE_HOME:-$HOME/.cache}/qa-11x-fleet-sync/`, support user-writable external `--manifest` paths alongside the read-only default catalog, and use `readlink -f` in `scripts/fleet-sync.sh` so the CLI operates identically from both a local Git clone and a read-only `/usr/share/qa-11x-fleet-sync/` `.deb` installation.

---

## ⏳ Milestone 2: `v0.3.0` — Offline Trivy Cache, `docker-bake.hcl` Source Audit, `.deb` Packaging & Hub Fleet Entries

- [ ] Support persistent read-write and offline Trivy vulnerability DB caches (`--trivy-cache-dir`, `--offline-trivy-db`) plus local image tarball scanning (`docker save` mounted `:ro` into a `--network none --read-only` Trivy container) so sequential `verify-contracts` runs eliminate redundant DB and layer downloads.
- [ ] Add `audit-sources --docker-qa-dir <path>` to cross-check local `docker-qa/*/docker-bake.hcl` targets and `buildqa.sh` paths against `fleet-manifest.json` (detecting missing directories, broken paths, or unpinned tags).
- [ ] Support opt-in secondary LTS/version matrices declared in `docker-bake.hcl` (Python `3.11–3.14`, Node `22/24`, PHP `8.2–8.4`) under a dedicated `--include-matrix` profile without slowing default `check`.
- [ ] Validate digest parity across `README.md`, `TESTING.md`, and `stackRegistry.ts` via `rotate --dry-run --strict` and add `--report-md <path>` to `rotate --dry-run` and `check` for human-reviewable multi-repo summaries before local commits.
- [ ] Add local Rule Zero Debian/Ubuntu packaging target `make build-deb` (`dpkg-deb --build --root-owner-group`, `Architecture: all`, `Recommends: docker.io | docker-ce-cli`, `/usr/bin/qa-11x-fleet-sync` → `/usr/share/qa-11x-fleet-sync/`, plus `SHA256SUMS`) as an optional distribution channel alongside Git cloning, verified via an offline `.deb` installation smoke test in Docker.
- [ ] Register `sinfallas/qa-11x-hub-api` and `sinfallas/qa-11x-hub-web` in `fleet-manifest.json` once published to Docker Hub by `qa-11x-hub` (`v0.2.0`) so Hub multi-arch digests participate in `check`, `verify-contracts`, and `export-lock`.

---

## ⏳ Milestone 3: `v1.0.0` — Signed Lockfile Sidecar, `buildqa.sh` Hook & Ecosystem Certification

- [ ] Emit deterministic SHA-256 and optional keyed HMAC-SHA256 attestation sidecars (`fleet.lock.json.sha256` / `FLEET_SIGNING_KEY` via env) during `export-lock`, plus optional keyed HMAC sealing for `.agents/.cache/fleet-certification.json` (pure Python 3.15 stdlib, zero external runtime dependencies).
- [ ] Provide an opt-in local post-build snippet for `docker-qa/buildqa.sh` running `./scripts/fleet-sync.sh check --group qa-11x && ./scripts/fleet-sync.sh verify-contracts --group qa-11x` after multi-arch builds (strictly local under `QA-GIT-GATE-01`, zero auto-push).
- [ ] Certify `dist/fleet.lock.json` (`schema_version: "1.0"`) inside `qa-11x-lab` cross-repo suites `E2E-01` and `E2E-02`, and align opt-in `qa-11x doctor --fleet-lock` / `inspect_project_config` consumer warnings with `qa-testing-blueprints` (`Milestone 44`).
- [ ] Tag and certify `v1.0.0` with `>= 95%` Python line+branch coverage, `>= 95%` rootless `kcov` Bash coverage, `>= 80%` MSI, `0` STIG/OWASP findings, and `QA-GIT-MODE-01` (`100755`) parity on `scripts/fleet-sync.sh`.

---

## 🧪 Laboratory Design

### Embedded Offline Laboratory (`tests/lab/`)
- **Location & Zero-Repo Policy:** Embedded directly in `tests/lab/{fixtures/{virgin,nominal,degraded},mutants,verify_lab.py}` (zero separate `-lab` repository).
- **Trimodal Fixtures:**
  - *Virgin:* Minimal valid `fleet-manifest.json` without `.agents/.cache/fleet-certification.json` (asserts fail-closed `rotate --apply` block and clean `export-lock` with `certified: false`).
  - *Nominal:* Two-image manifest + valid `PASSED` `fleet-certification.json` + synthetic consumer repository (`docker-compose.qa.yml` + `Makefile`) exercising full `rotate --dry-run` → `rotate --apply` → `export-lock` (`R2`: `certified: true` and `certified_at` preserved after manifest update).
  - *Degraded:* Expired certification cache (`> 24h`), tampered `summary_sha256`, mismatched `manifest_sha256`, unpinned image tag without `@sha256:`, and duplicate JSON keys.
- **Adversarial Negative Mutants:** `rotate --apply` without `PASSED` certification, `SEC-PATH-01` path traversal (`../`) and symlink escape outside repo root, truncated digest (`< 64` hex), and cross-host `Authorization` header leak / private IP `realm` SSRF in `oci_client.py` transport mocks.
- **Offline Execution Command & Budget:** `make qa-lab` runs `docker compose -f docker-compose.qa.yml run --rm -T qa-python python3 tests/lab/verify_lab.py` (`--rm --restart=no --network none --cap-drop=ALL --read-only`, `QA_MAX_CONCURRENT_CONTAINERS=1`, `QA-DOCKER-LOOP-01`), mounting fixtures `:ro` into `/tmp`, verifying Zero-Footprint before/after, and completing in `< 60s`.

### Cross-Repo E2E Participation (`qa-11x-lab`)
- **`E2E-01` (`golden-chain-offline`, `< 90s`):** Step 2 executes `export-lock` offline against a certified sandbox manifest and writes `bus/fleet.lock.json` (`schema_version: "1.0"`), directly consumed by `qa-11x-compliance-bundle` (Step 4) and `qa-11x-hub` (Step 5) without schema adapters.
- **`E2E-02` (`adversarial-chain-fail-closed`):** Injects an uncertified/drifted `fleet.lock.json` mutant into the bus to verify fail-closed detection downstream while guaranteeing Zero-Footprint on `qa-11x-fleet-sync` mounted `:ro`.

---

## 🔗 Integration Contracts & Non-Regression

| Artifact / Schema | Role | Counterparties | `schema_version` | Compatibility & Non-Regression Policy |
| :--- | :---: | :--- | :---: | :--- |
| `fleet-manifest.json` | Owner | `qa-11x-fleet-sync`, `docker-qa` | `"1.0"` | Strict JSON (no duplicate keys), `SEC-PATH-01` `skip_paths`, `@sha256:<64-hex>` mandatory. |
| `.agents/.cache/fleet-certification.json` | Owner | `qa-11x-fleet-sync` (`verify-contracts` → `rotate` → `export-lock`) | `"1.0"` | Fail-closed TTL (`24h`), canonical `summary_sha256`, `R2` re-anchored across `rotate --apply`. |
| `dist/fleet.lock.json` | **Owner** | `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`, `qa-testing-blueprints` (`doctor` opt-in) | `"1.0"` | Frozen Single Source of Truth (`manifest_sha256`, `certified_at`, `images[]`); additive fields only in `1.x`. |
| Trivy JSON (`SchemaVersion`, `Results[]`) | Consumer | `aquasec/trivy` (ephemeral Docker) | `2` | Fail-closed on corrupt/empty JSON or `HIGH/CRITICAL` exceeding `trivy_gate`. |

- **Non-Regression Invariants:** Zero `/var/run/docker.sock` mounting anywhere; strictly 1 container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`); pure Python 3.15 stdlib (`dependencies = []`, `mypy --strict`, Ruff `C901 <= 5`, `>= 95%` line+branch coverage); `scripts/fleet-sync.sh` kept `100755` (`QA-GIT-MODE-01`); zero CI deploy/push/PR bots (`QA-GIT-GATE-01`).

---

## 🚫 Out of Scope / Non-Goals

- **OCI 1.1 Referrers API, GHCR/MCR private auth & Cosign/Sigstore verification (deferred post-`v1.0.0`):** Low immediate ROI for the 33 public catalog images and introduces online PKI/transparency-log coupling incompatible with the offline-first `v0.2.0–v1.0.0` cycle.
- **External Python runtime dependencies, PyPI distribution, or baking `fleet-sync` into `sinfallas/base-python-uv:3.15`:** Permanently rejected (`dependencies = []`, avoids circular dependency with the base image it audits; optional `.deb` packaging wraps the read-only host CLI while reusing `base-python-uv:3.15` unmodified).
- **Automated PR bots, remote CI rotation jobs, or auto-`git push`:** Permanently vetoed by `QA-GIT-GATE-01` (100% local operator sovereignty; `.github/workflows/ci.yml` stays verification-only).
- **Mounting `/var/run/docker.sock` inside any container:** Permanently vetoed by Rule Zero; container orchestration remains exclusively in the host Bash wrapper (`scripts/fleet-sync.sh`).
- **Separate `qa-11x-fleet-sync-lab` repository:** Permanently rejected; all domain lab fixtures and negative mutants live inside `tests/lab/`.
