<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# `qa-11x-fleet-sync`

[![License: MIT](https://img.shields.io/badge/License-MIT-46b074.svg)](LICENSE)
[![Python 3.15 stdlib](https://img.shields.io/badge/Python-3.15_stdlib-22d3ee.svg)](pyproject.toml)
[![Rule Zero Docker](https://img.shields.io/badge/Execution-Rule_Zero_Docker-0ea5e9.svg)](#rule-zero--local-sovereignty)
[![QA-11X Ecosystem](https://img.shields.io/badge/Ecosystem-QA--11X-46b074.svg)](https://github.com/tecno-consultores/qa-11x)

**Local-first OCI digest verifier, runtime contract certifier, and atomic `@sha256:` rotator for the [QA-11X](https://github.com/tecno-consultores/qa-11x) Docker container fleet.**

`qa-11x-fleet-sync` prevents cold-runner `404 not found` pull failures and silent runtime regressions across multi-repo QA-11X workspaces (`qa-11x`, `qa-11x-lab`, `qa-11x-website`, and consumer repositories) whenever base images (`sinfallas/*`) or third-party sidecars are rebuilt.

---

## Why This Tool Exists

Pinning Docker images by multi-arch OCI digest (`@sha256:...`) is mandatory for supply-chain security, but creates two recurring operational hazards when base images are updated:

1. **Retired Digests (`404 Not Found`):** Cached local images mask upstream manifest deletion until a cold CI runner or clean workstation fails to pull.
2. **Breaking Runtime Drift:** Hardened image rebuilds can change embedded toolchains (for example, blocking `npm`/`npx` in favor of `pnpm`, or bumping `opentelemetry-sdk` inside Python base images).

`qa-11x-fleet-sync` enforces a strict **Check → Verify Contracts → Rotate** local workflow so a digest is **never** promoted unless its multi-arch platforms, runtime probes, and Trivy security gate (`HIGH/CRITICAL = 0`) all pass first.

---

## Rule Zero & Local Sovereignty

- **100% Local Control (`QA-GIT-GATE-01`):** No remote deployment Actions, no automated PR bots, and no automatic `git push`. GitHub Actions (when enabled) runs read-only tests exclusively. Every rotation, commit, and push stays under explicit local operator control.
- **Zero Host Pollution (`Rule Zero`):** Requires only Docker Engine on the host (no host Python, `pip`, `node`, or `make`).
- **Zero `docker.sock` Mounting:** `check` and `rotate` run inside ephemeral `--cap-drop=ALL --read-only` containers; `verify-contracts` is orchestrated from the host shell wrapper launching **1 ephemeral non-root container at a time** (`QA_MAX_CONCURRENT_CONTAINERS=1`, `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`).
- **Zero External Python Dependencies:** Pure Python 3.15 standard library (`urllib.request`, `concurrent.futures`, `json`, `re`, `pathlib`, `hashlib`).

---

## Quick Start

### Prerequisites
- Docker Engine available for the current non-root user.
- Local checkouts of the target QA-11X repositories you want to audit or rotate.

### 1. Check All Pinned Digests (`~2–3s`, zero pulls)

Queries the live OCI Registry v2 API (`HEAD` requests, no Docker Hub pull quota consumed) for every image declared in `fleet-manifest.json`:

```bash
./scripts/fleet-sync.sh check
```

Classifies every entry as:
- `OK` — Pinned digest resolves and matches the live multi-arch tag.
- `DRIFT_STALE` — Pinned digest still resolves, but the tag moved to a newer digest (imminent GC risk).
- `BROKEN_404` — Pinned digest no longer exists in the registry (breaks cold runners).
- `ARCH_MISMATCH` — Live manifest lost a required platform (`linux/amd64` or `linux/arm64`).

**Semantic Exit Codes:** `0` = all `OK`, `10` = `DRIFT_STALE` detected, `20` = `BROKEN_404` or `ARCH_MISMATCH`.

### 2. Certify Candidate Images (`verify-contracts`)

Pulls **only** changed candidate digests and validates each image sequentially (`1` container at a time):
1. Non-root arbitrary UID execution (`-u "$(id -u):$(id -g)" -e HOME=/tmp`).
2. Declarative runtime probes from `fleet-manifest.json` (embedded binaries, telemetry opt-out flags, ABI invariants).
3. Trivy vulnerability scan (`--scanners vuln --severity HIGH,CRITICAL --ignore-unfixed --exit-code 1`).

```bash
./scripts/fleet-sync.sh verify-contracts
```

If any contract or Trivy gate fails, promotion is blocked **before** any repository file is touched.

### 3. Rotate Certified Digests Locally (`rotate`)

Preview changes first (`--dry-run`), then apply atomically (`--apply`) across one or more local repositories:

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

After `--apply`, run your normal local QA certification (`make test` / `certify`) and commit locally.

### 4. Export Signed Fleet Lockfile (`export-lock`)

Generates a deterministic `fleet.lock.json` + SHA-256 digest summary that consumer repositories or `qa-11x doctor` can reference:

```bash
./scripts/fleet-sync.sh export-lock --output dist/fleet.lock.json
```

---

## Declarative Catalog (`fleet-manifest.json`)

`fleet-manifest.json` is the Single Source of Truth for the 13 official `sinfallas/*` base images and peripheral sidecars (`postgres`, `keydb`, `trivy`, `playwright`, `k6`, `actionlint`, `semgrep`, etc.):

```json
{
  "schema_version": "1.0",
  "images": [
    {
      "id": "node-ionic-26",
      "repo": "sinfallas/base-node-ionic",
      "tag": "26",
      "digest": "sha256:3349056a95914ff0d8ea2373ef21f9519d2350c5fbf14cbc99b5b87b1904ccf9",
      "required_platforms": ["linux/amd64", "linux/arm64"],
      "require_non_root": true,
      "trivy_gate": { "max_high": 0, "max_critical": 0 },
      "runtime_probes": [
        "node -v",
        "pnpm -v",
        "calm --help >/dev/null",
        "promptfoo --version >/dev/null",
        "! npm --version >/dev/null 2>&1"
      ]
    }
  ],
  "skip_paths": [
    "CHANGELOG.md",
    "CHANGELOG.es.md",
    "mcp-server/CHANGELOG.md",
    "mcp-server/CHANGELOG.es.md",
    "manifest.json",
    "graphify-out/**"
  ]
}
```

---

## Repository Layout

```text
qa-11x-fleet-sync/
├── fleet-manifest.json          # Single Source of Truth: digests, platforms & runtime probes
├── scripts/
│   └── fleet-sync.sh            # Rule Zero host wrapper (check, verify-contracts, rotate, export-lock)
├── src/
│   └── fleet_sync/
│       ├── __init__.py
│       ├── cli.py               # CLI entrypoint (stdlib only)
│       ├── oci_client.py        # Concurrent OCI Registry v2 HEAD & manifest-list inspector
│       ├── contracts.py         # Contract execution plan & Trivy gate parser
│       └── rotator.py           # Atomic @sha256 full & short-prefix repo rotator
├── tests/
│   ├── test_oci_client.unit.py
│   ├── test_contracts.unit.py
│   ├── test_rotator.unit.py
│   └── bats/
│       └── test_fleet_sync.bats
├── Makefile                     # Ephemeral Docker QA targets (ruff, mypy --strict, pytest >=95%, BATS)
├── AGENTS.md                    # QA-11X Thin-Repo connector
└── LICENSE                      # MIT License
```

---

## Quality Gate (Standard QA-11X)

All tests and static checks run strictly inside ephemeral non-root Docker (`Rule Zero`):

```bash
make qa-lint   # ruff (CC <= 5), mypy --strict, shellcheck -x, shfmt
make qa-unit   # pytest (>= 95% line & branch coverage) + BATS + kcov
make qa-all    # Full local verification
```

---

## Ecosystem

- **[`tecno-consultores/qa-11x`](https://github.com/tecno-consultores/qa-11x)** — Standard QA-11X blueprints, skills, and `@sinfallas/mcp-qa-11x` MCP Server.
- **[`tecno-consultores/qa-11x-lab`](https://github.com/tecno-consultores/qa-11x-lab)** — Multi-stack polyrepo Ground-Truth Testbed.
- **[`tecno-consultores/qa-11x-website`](https://github.com/tecno-consultores/qa-11x-website)** — Official bilingual documentation portal (`https://qa-11x.tecnoconsultores.net/`).

---

## Contributing & Community

- Read [`CONTRIBUTING.md`](CONTRIBUTING.md) before proposing changes or running local validations.
- All participants must abide by our [`CODE_OF_CONDUCT.md`](CODE_OF_CONDUCT.md) and report vulnerabilities privately via [`SECURITY.md`](SECURITY.md).

---

## License

MIT License — Copyright (C) 2026 [Jesus Palencia](https://github.com/sinfallas) (Creado en [Tecno Consultores](https://www.tecnoconsultores.net/)). See [`LICENSE`](LICENSE) for details.
