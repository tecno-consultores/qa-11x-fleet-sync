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
> 3. **Delivered History (`v0.1.0–v1.1.3`):** Permanently preserved in [`CHANGELOG.md`](CHANGELOG.md), [`TESTING.md`](TESTING.md), [`SECURITY.md`](SECURITY.md), and `git log`.

---

## 📊 Active & Planned Milestones

| Milestone | Scope, Target Release, Wave & Dependencies | Priority & Verifiable Exit Criteria | Status | Progress |
| :--- | :--- | :--- | :---: | :---: |
| **Post-`v1.1.x` Backlog** | `v1.2.0+` (Optional / Deferred) — Host-Local `docker-qa` Audits, Offline Trivy Tarball Cache & Secondary LTS Matrices | **Low** · Strictly opt-in post-`v1.1.x` enhancements; zero breaking changes to `fleet.lock.json` `"1.0"` | ⏳ Pending | `0%` |

---

## ⏳ Post-`v1.1.x` Backlog (Optional / Deferred)

- [ ] Execute an operator-triggered live certified rotation (`./scripts/fleet-sync.sh verify-contracts --group qa-11x` → `rotate --apply`) across sibling repositories whenever upstream base image digests change.
- [ ] Support persistent read-write and offline Trivy vulnerability DB caches (`--trivy-cache-dir`, `--offline-trivy-db`) plus local image tarball scanning (`docker save` mounted `:ro` into a `--network none --read-only` Trivy container).
- [ ] Add `audit-sources --docker-qa-dir <path>` to cross-check local `docker-qa/*/docker-bake.hcl` targets and `buildqa.sh` paths against `fleet-manifest.json`.
- [ ] Support opt-in secondary LTS/version matrices declared in `docker-bake.hcl` (Python `3.11–3.14`, Node `22/24`, PHP `8.2–8.4`) under `--include-matrix`.
- [ ] Add `rotate --dry-run --strict` and `--report-md <path>` human-reviewable multi-repo summaries.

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
| `dist/fleet.lock.json` + `.sha256`/`.hmac`/`.cosign.bundle` | **Owner** | `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`, `qa-testing-blueprints` (`doctor --fleet-lock`), `ops-11x` | `"1.0"` | Frozen Single Source of Truth (`manifest_sha256`, `certified_at`, `images[]`, `45` entries: `21` `qa-11x` + `16` `third-party` + `8` `ops-11x`) with deterministic `.sha256`, optional keyed `.hmac`, and detached `.cosign.bundle` sidecars; additive fields only in `1.x`. |
| Trivy JSON (`SchemaVersion`, `Results[]`) | Consumer | `aquasec/trivy` (ephemeral Docker) | `2` | Fail-closed on corrupt/empty JSON or `HIGH/CRITICAL` exceeding `trivy_gate`. |

- **Non-Regression Invariants:** Zero `/var/run/docker.sock` mounting anywhere; strictly 1 container at a time (`QA_MAX_CONCURRENT_CONTAINERS=1`); pure Python 3.15 stdlib (`dependencies = []`, `mypy --strict`, Ruff `C901 <= 5`, `>= 95%` line+branch coverage); `scripts/fleet-sync.sh` kept `100755` (`QA-GIT-MODE-01`); zero CI deploy/push/PR bots (`QA-GIT-GATE-01`).

---

## 🚫 Out of Scope / Non-Goals

- **OCI 1.1 Referrers API, GHCR/MCR private auth & online Sigstore/Rekor transparency logs (deferred post-`v1.1.x`):** Low immediate ROI for the 45 public catalog images and introduces online PKI/transparency-log coupling incompatible with offline-first verification (offline Cosign v3 detached `.cosign.bundle` signing and read-only `verify-cosign` shipped in `v1.1.0`).
- **External Python runtime dependencies, PyPI distribution, AI-built `.deb` packages, or baking `fleet-sync` into `sinfallas/base-python-uv:3.15`:** Permanently rejected (`dependencies = []`, avoids circular dependency with the base image it audits; Debian/Ubuntu distribution delivers verified clean payloads plus `packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json` for manual operator builds on Launchpad.net `ppa:sinfallas/stuff`).
- **Automated PR bots, remote CI rotation jobs, or auto-`git push`:** Permanently vetoed by `QA-GIT-GATE-01` (100% local operator sovereignty; `.github/workflows/ci.yml` stays verification-only).
- **Mounting `/var/run/docker.sock` inside any container:** Permanently vetoed by Rule Zero; container orchestration remains exclusively in the host Bash wrapper (`scripts/fleet-sync.sh`).
- **Separate `qa-11x-fleet-sync-lab` repository:** Permanently rejected; all domain lab fixtures and negative mutants live inside `tests/lab/`.
