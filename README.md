<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-fleet-sync`

> 🌐 **Language:** **English (Canonical)** · [🇪🇸 Leer en Español](README.es.md) · 📚 **[Full Documentation (`docs-11x`)](https://docs-11x.tecnoconsultores.net/qa-11x/repos/qa-11x-fleet-sync/)**

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Tier: Enterprise](https://img.shields.io/badge/QA--11X-Enterprise-22d3ee.svg)](.qa-11x.json)
[![Python 3.15 stdlib](https://img.shields.io/badge/Python-3.15_stdlib-22d3ee.svg)](pyproject.toml)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero--local-sovereignty)
[![QA-11X Ecosystem](https://img.shields.io/badge/Ecosystem-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x-ecosystem)

**Local-first OCI digest verifier, runtime contract certifier, and atomic `@sha256:` rotator for the [QA-11X](https://github.com/tecno-consultores/qa-11x) Docker container fleet.**

> **Standalone Tool Usage Model (Important):**
> - **Install via Official Ubuntu PPA or Clone Separately:** Install the live signed `.deb` package on Ubuntu 24.04 LTS (`noble`) / 26.04 LTS (`resolute`) from [`ppa:sinfallas/stuff`](https://launchpad.net/~sinfallas/+archive/ubuntu/stuff) (`sudo add-apt-repository ppa:sinfallas/stuff && sudo apt update && sudo apt install qa-11x-fleet-sync`, installing `/usr/bin/qa-11x-fleet-sync` → `/usr/share/qa-11x-fleet-sync/`), or clone `qa-11x-fleet-sync` outside your application repositories (`packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json`). **Never vendor or copy this tool into target user repositories.**
> - **Zero PyPI & Zero Circular Base-Image Baking:** Pure Python 3.15 stdlib (`dependencies = []`, zero PyPI package). It is **never baked into `sinfallas/base-python-uv:3.15`** to prevent a circular dependency with the base image it audits.
> - **External Target Execution:** Invoke from your standalone checkout (or `/usr/bin/qa-11x-fleet-sync` via `readlink -f`) pointing at external repositories and optional external manifests:
>   `./scripts/fleet-sync.sh <check|verify-contracts|rotate|export-lock> [--manifest <path>] [--repo <path>]`

`qa-11x-fleet-sync` prevents cold-runner `404 not found` pull failures and silent runtime regressions across multi-repo QA-11X workspaces (`qa-11x`, `qa-11x-lab`, `qa-11x-website`, and consumer repositories) whenever base images (`sinfallas/*`) or third-party sidecars are rebuilt.

---

## Why This Tool Exists

Pinning Docker images by multi-arch OCI digest (`@sha256:...`) is mandatory for supply-chain security, but creates two recurring operational hazards when base images are updated:

1. **Retired Digests (`404 Not Found`):** Cached local images mask upstream manifest deletion until a cold CI runner or clean workstation fails to pull.
2. **Breaking Runtime Drift:** Hardened image rebuilds can change embedded toolchains (for example, blocking `npm`/`npx` in favor of `pnpm`, or bumping `opentelemetry-sdk` inside Python base images).

`qa-11x-fleet-sync` enforces a strict **Check → Verify Contracts → Rotate → Export Lock** local workflow so a digest is **never** promoted unless its multi-arch platforms, runtime probes, and Trivy security gate (`HIGH/CRITICAL = 0`) all pass first.

---

## Rule Zero & Local Sovereignty

- **100% Local Control (`QA-GIT-GATE-01`):** No remote deployment Actions, no automated PR bots, and no automatic `git push`. GitHub Actions runs strictly read-only verification (`permissions: contents: read`, `persist-credentials: false`, SHA-40 pinned actions). Every rotation, commit, and push stays under explicit local operator control.
- **Zero Host Pollution (`Rule Zero`):** Requires only Docker Engine on the host (no host Python, `pip`, `node`, or `make`).
- **Zero `docker.sock` Mounting:** `check`, `rotate`, and `export-lock` run inside ephemeral `--cap-drop=ALL --read-only` containers; `verify-contracts` is orchestrated from the host shell wrapper launching **1 ephemeral non-root container at a time** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`).
- **SSRF, Pre-DNS Pinning & Redirect Hardening (`SEC-SSRF-01`):** Pure Python 3.15 stdlib OCI transport rejects non-HTTPS URLs, pre-resolves every hostname via `socket.getaddrinfo` blocking non-global IPs (RFC1918, CGNAT `100.64.0.0/10`, loopback, link-local/IMDS `169.254.0.0/16`, multicast, unspecified, reserved, IPv6 ULA/link-local/IPv4-mapped/6to4/Teredo), pins TCP connections to the verified IP with TLS SNI + `Host` set to the original hostname (closing DNS-rebinding TOCTOU), enforces redirect hop limits (`<= 5`), strips `Authorization` on cross-origin redirects, and bounds response reads (`MAX_RESPONSE_BYTES`).
- **Dual-Mode Git-Clone / `.deb` Cache & `R2` Continuity:** Resolves its own root via `readlink -f`, defaults certification cache storage to `${FLEET_SYNC_CACHE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/qa-11x-fleet-sync}/fleet-certification.json` (mode `0600`), supports external writable `--manifest <path>`, and atomically re-anchors `manifest_sha256` after `rotate --apply` so an immediate `export-lock` emits `certified: true` and preserves `certified_at` in `dist/fleet.lock.json` (`schema_version: "1.0"`).

---

## Quick Start

### Prerequisites
- Docker Engine available for the current non-root user.
- Local checkouts of the target QA-11X repositories you want to audit or rotate.

### Optional: Install System-Wide via Ubuntu Launchpad PPA

```bash
sudo add-apt-repository ppa:sinfallas/stuff
sudo apt update && sudo apt install qa-11x-fleet-sync
# Then invoke `qa-11x-fleet-sync` in place of `./scripts/fleet-sync.sh`
```

### 1. Check All Pinned Digests (`~2–3s`, zero pulls)

Queries the live OCI Registry v2 API (`HEAD` requests, no Docker Hub pull quota consumed) for all `53` images declared in `fleet-manifest.json` (`29` `qa-11x` + `16` `third-party` + `8` `ops-11x`):

```bash
./scripts/fleet-sync.sh check [--group qa-11x|third-party|ops-11x] [--manifest <path>]
```

Classifies every entry as:
- `OK` — Pinned digest resolves and matches the live multi-arch tag.
- `DRIFT_STALE` — Pinned digest still resolves, but the tag moved to a newer digest (imminent GC risk).
- `BROKEN_404` — Pinned digest no longer exists in the registry (breaks cold runners).
- `ARCH_MISMATCH` — Live manifest lost a required platform (`linux/amd64` or `linux/arm64`).

**Semantic Exit Codes:** `0` = all `OK`, `10` = `DRIFT_STALE` detected, `20` = `BROKEN_404`, `ARCH_MISMATCH`, or `ERROR`.

### 2. Certify Candidate Images (`verify-contracts`)

Pulls **only** changed candidate digests and validates each image sequentially (`1` container at a time):
1. Non-root arbitrary UID execution (`-u "$(id -u):$(id -g)" -e HOME=/tmp`).
2. Declarative runtime probes from `fleet-manifest.json` (embedded binaries, telemetry opt-out flags, ABI invariants).
3. Trivy vulnerability scan (`--scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --format json`, fail-closed on corrupt JSON or `> 0`).

```bash
./scripts/fleet-sync.sh verify-contracts --group qa-11x
```

If any contract or Trivy gate fails, promotion is blocked **before** any repository file is touched.

### 3. Rotate Certified Digests Locally (`rotate`)

Preview changes first (`--dry-run`, `:ro`), then apply atomically (`--apply`, `R2` re-anchoring `manifest_sha256` in the XDG certification cache) across one or more local repositories:

```bash
# Dry-run diff preview (read-only, --network none)
./scripts/fleet-sync.sh rotate --dry-run \
  --repo ../qa-testing-blueprints \
  --repo ../qa-11x-lab \
  --repo ../qa-11x-website

# Apply certified rotations locally (preserves historical CHANGELOG*.md and graphify-out/)
./scripts/fleet-sync.sh rotate --apply \
  --repo ../qa-testing-blueprints \
  --repo ../qa-11x-lab
```

After `--apply`, run your normal local QA certification (`make qa-all` / `certify`) and commit locally.

### 4. Export Frozen Fleet Lockfile (`export-lock`)

Generates deterministic `dist/fleet.lock.json` (`schema_version: "1.0"`, `certified: true` and `certified_at` preserved immediately after `rotate --apply`) alongside `dist/fleet.lock.json.sha256` (and optional keyed `FLEET_SIGNING_KEY` `.hmac` sidecar) consumed by `qa-11x-hub`, `qa-11x-compliance-bundle`, `qa-11x-ci-adapters`, and `qa-11x doctor --fleet-lock`:

```bash
./scripts/fleet-sync.sh export-lock --output dist/fleet.lock.json
```

---

## Declarative Catalog (`fleet-manifest.json`)

`fleet-manifest.json` (`schema_version: "1.0"`) is the Single Source of Truth for `47` pinned images aligned with all active `docker-qa` source repositories plus `qa-11x-hub` and `ops-11x` (`23` `"group": "qa-11x"` entries carrying `"source_dir"` provenance + `16` `"group": "third-party"` sidecars + `8` `"group": "ops-11x"` entries). Opt-in local post-build hook snippet: [`docs/buildqa-hook.sh.example`](docs/buildqa-hook.sh.example).

---

## Architecture & Quality Gate (Standard QA-11X Enterprise)

- **FINOS CALM Architecture Model:** [`architecture/qa-11x-fleet-sync.calm.json`](architecture/qa-11x-fleet-sync.calm.json)
- **Active EARS Feature Specification:** [`docs/specs/features/v020-fleet-lock-and-enterprise.spec.md`](docs/specs/features/v020-fleet-lock-and-enterprise.spec.md)

All tests, embedded lab runs, mutation testing, and static checks execute strictly inside ephemeral non-root Docker (`Rule Zero`):

```bash
make qa-lint             # ruff (CC <= 5), mypy --strict, radon Grade A, bandit, shellcheck -x, shfmt, 100755
make qa-unit             # pytest (>= 95% line & branch coverage) + BATS + rootless kcov (>= 95%)
make qa-lab              # embedded offline laboratory (trimodal + mutants, < 60s, Zero-Footprint)
make qa-mutation         # offline mutmut mutation testing (MSI >= 80%)
make verify-deb-payload  # verify Launchpad.net manual deb payload MANIFEST.json (zero .deb built)
make qa-all              # full local verification (qa-lint + qa-unit)
```

---

## Official 10-Repository QA-11X Ecosystem

| Role | Repository | Purpose | Distribution Channel(s) |
| :--- | :--- | :--- | :--- |
| **Control Plane** | [`tecno-consultores/qa-11x-ecosystem`](https://github.com/tecno-consultores/qa-11x-ecosystem) | Global wave order (`ROADMAP`), shared contracts (`CONTRACTS`), suite changelog, and cross-repo EARS specs | Git (`DOCS_ONLY` governance) |
| **Core Engine** | [`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x) *(local: `qa-testing-blueprints`)* | Standard QA-11X blueprints (`15` stacks), `13` modular skills, `20` canonical MCP tools, `14` CLI commands | `npmjs` (`@sinfallas/mcp-qa-11x`) + MCP Registry |
| **Public Portal** | [`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website) | Official unified end-user portal for the entire QA-11X suite (bilingual SSG, `/ecosystem/`, `/benchmarks/`, `llms.txt`) | Cloudflare Pages (`https://qa-11x.tecnoconsultores.net/`) |
| **Ground-Truth Lab** | [`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab) | Multi-stack polyrepo testbed, opt-in A/B runner (`benchmarks/agentic/`), and chained 9-repo E2E (`E2E-01`/`E2E-02`) | Local Git clone + Rule Zero Docker |
| **Fleet Ops** | [`tecno-consultores/qa-11x-fleet-sync`](https://github.com/tecno-consultores/qa-11x-fleet-sync) | Local OCI digest verifier, runtime contract certifier, and atomic `@sha256:` rotator (`47` images) | Launchpad PPA (`ppa:sinfallas/stuff`) + standalone Git clone |
| **CI Adapters** | [`tecno-consultores/qa-11x-ci-adapters`](https://github.com/tecno-consultores/qa-11x-ci-adapters) | Verification-only CI templates for GitLab CI Components, Azure DevOps, Bitbucket, and Forgejo/Gitea | Git ref/SHA-40 (direct GitHub + GitLab mirror) |
| **Compliance** | [`tecno-consultores/qa-11x-compliance-bundle`](https://github.com/tecno-consultores/qa-11x-compliance-bundle) | Deterministic zero-source NIST OSCAL 1.1.3, traceability matrix, and in-toto/SLSA Release Evidence Bundler | Launchpad PPA (`ppa:sinfallas/stuff`) + standalone Git clone |
| **Governance Hub** | [`tecno-consultores/qa-11x-hub`](https://github.com/tecno-consultores/qa-11x-hub) | Self-hosted multi-tenant FastAPI + PG17 RLS + WORM + KeyDB + Vue 3 governance portal (zero source upload) | Docker Compose + Docker Hub (`sinfallas/qa-11x-hub-{api,web}`) |
| **Visual Studio** | [`tecno-consultores/qa-11x-ui`](https://github.com/tecno-consultores/qa-11x-ui) | Strictly read-only `SEP-1865` single-file MCP App (`< 2 MiB`, `1` model tool) for Antigravity, VS Code & MCP hosts | `npmjs` (`@sinfallas/qa-11x-ui`) + MCP Registry |
| **Benchmarks** | [`tecno-consultores/qa-11x-bench`](https://github.com/tecno-consultores/qa-11x-bench) | `$0` offline statistical validator (`pass^k`, bootstrap CI), versioned registry, and `dist/leaderboard.json` builder | Local Git clone + feeds `qa-11x-website` |

---

## Contributing & Community

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md), [`TESTING.md`](TESTING.md), [`ROADMAP.md`](ROADMAP.md), and [`CHANGELOG.md`](CHANGELOG.md) before proposing changes or running local validations.
- All participants must abide by our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

---

## License

MIT License — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). See [`LICENSE`](LICENSE) for details.
