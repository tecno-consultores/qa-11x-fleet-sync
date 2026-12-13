# SPDX-License-Identifier: MIT
<!-- QA-11X Standard Governance -->

# 🤖 AI Agent Directives & Technical Governance — qa-11x-fleet-sync

<!-- QA_11X_MCP_CONNECTOR_START -->
## 🤖 QA 11X Thin-Repo Connector (`@sinfallas/mcp-qa-11x`)

Project `qa-11x-fleet-sync` enforces **Standard QA-11X** (stacks: `python, bash-scripts`). Do NOT duplicate global skills/rules locally in `.agents/`.

- **Language Policy:** Interact in user's prompt language; commits & human docs match README.md/CHANGELOG.md (keep AGENTS.md & .agents/** concise English).
- **Tier & Routing (`qa-11x-architect` + MCP `qa-11x`):** Announce `[QA-11X | Tier: <tier> | Path: <DOCS_ONLY|MICRO_CHANGE|FULL_11X>]` (`.qa-11x.json` v3; default `standard`; ask once if `!tierConfirmedByUser`/missing gov docs; `/plan` reads `<=80L`; sync `CHANGELOG`/`TESTING`/`ROADMAP` pre-commit). Paths: `DOCS_ONLY` (`0` Docker), `MICRO_CHANGE` (`<=3` files), `FULL_11X` (`/plan` + `session_flight_recorder`).
- **Gates:** (1) **Rule Zero** — tests/linters/migrations in non-root ephemeral Docker (`run_ephemeral_qa`/`make`, serialized 1 container at a time; zero parallel subagent `docker run`; `--rm --restart=no --network none` offline); (2) **AST-First & Objective Critique** — `inspect_ast_blast_radius` before edits, skip praise, verify premises; (3) **`QA-TEST-SYNC-01`** — co-evolve unit (`>=95%`), BATS & Karate; (4) **`QA-GIT-GATE-01`** — `certify_11x_gate`, `clean_workspace_11x` (caches; keep reports/images), local `git commit` only (NEVER auto-`git push`).
<!-- QA_11X_MCP_CONNECTOR_END -->

## Project-Specific Invariants (`qa-11x-fleet-sync`)

- **Pure Python 3.15 Stdlib Engine (`src/fleet_sync/`):** Zero third-party runtime dependencies; `mypy --strict`, Ruff `C901 <= 5`, and `>= 95%` line & branch coverage.
- **Zero `docker.sock` Mounting:** Never mount `/var/run/docker.sock` into any container. `scripts/fleet-sync.sh` orchestrates `verify-contracts` sequentially on the host (`QA_MAX_CONCURRENT_CONTAINERS=1`) using `--rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true`.
- **Fail-Closed Rotation Gate:** `rotate --apply` must only promote digests recorded as `PASSED` in `.agents/.cache/fleet-certification.json` and enforce `SEC-PATH-01` containment.
- **Executable Integrity (`QA-GIT-MODE-01`):** Every `scripts/*.sh` entrypoint must stay `+x` on disk and `100755` in Git.
- **Local Sovereignty:** CI (`.github/workflows/ci.yml`) runs read-only tests and linters only (`permissions: contents: read`, `persist-credentials: false`, SHA-40 pinned actions). Never automate deployments or `git push`.
