# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Rule Zero Makefile — 100% ephemeral non-root Docker execution.

.PHONY: help qa-lint qa-unit qa-bats qa-all qa-clean clean

COMPOSE_FILE ?= docker-compose.qa.yml
PROJECT_DIR ?= $(CURDIR)
QA_UID ?= $(shell id -u)
QA_GID ?= $(shell id -g)
ALPINE_IMG := alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
export QA_UID QA_GID

help:
	@echo "qa-11x-fleet-sync (Rule Zero Docker QA):"
	@echo "  make qa-lint   - Ruff (CC<=5), mypy --strict, Radon, Bandit, ShellCheck, shfmt, mode 100755"
	@echo "  make qa-unit   - Pytest (>=95% line+branch cov) + BATS/kcov (>=95%)"
	@echo "  make qa-bats   - BATS-core + rootless kcov (>=95% cov)"
	@echo "  make qa-all    - Full local QA verification (qa-lint + qa-unit)"
	@echo "  make qa-clean  - Remove Level-1 technical caches (preserves reports and Docker images)"

qa-lint:
	@echo "🔍 [qa-lint] Python (ruff, mypy --strict, radon CC<=5, bandit) en Docker efímero..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python bash -euo pipefail -c '\
		ruff check src/ tests/ && \
		ruff format --check src/ tests/ && \
		mypy --strict --cache-dir=/tmp/mypy-cache src/ tests/ && \
		cc_out="$$(radon cc -s --min B src/)" && { [ -z "$$cc_out" ] || { printf "Radon CC > A:\n%s\n" "$$cc_out" >&2; exit 1; }; } && \
		mi_out="$$(radon mi -s --min B src/)" && { [ -z "$$mi_out" ] || { printf "Radon MI < A:\n%s\n" "$$mi_out" >&2; exit 1; }; } && \
		bandit -c pyproject.toml -q -r src/'
	@echo "🐚 [qa-lint] Bash (shellcheck -x, shfmt -i 2 -ci -d, +x mode) en Docker efímero..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -euo pipefail -c '\
		test -x scripts/fleet-sync.sh && \
		shellcheck -s bash -x -S warning scripts/*.sh && \
		shfmt -i 2 -ci -d scripts/*.sh'
	@echo "✅ [qa-lint] 0 errores."

qa-bats:
	@echo "🦇 [qa-bats] BATS-core + kcov rootless (>= 95%) en Docker efímero..."
	@mkdir -p .agents/.cache/coverage && chmod 0700 .agents/.cache .agents/.cache/coverage
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -euo pipefail -c '\
		kcov_out=/tmp/kcov-out; rm -rf "$$kcov_out"; \
		printf "%s\n" \
			"if [[ \"\$${KCOV_BASH_XTRACEFD:-}\" =~ ^[0-9]+\$$ ]] && [ -p \"/proc/\$${BASHPID}/fd/\$${KCOV_BASH_XTRACEFD}\" ]; then" \
			"  PS4='\''kcov@\$$""{BASH_SOURCE}@\$$""{LINENO}@'\''" \
			"  BASH_XTRACEFD=\"\$${KCOV_BASH_XTRACEFD}\"" \
			"  set -x" \
			"fi" >/tmp/kcov-env.sh; \
		printf "#!/usr/bin/env bash\nexport -n BASH_XTRACEFD 2>/dev/null || unset BASH_XTRACEFD\nexport BASH_ENV=/tmp/kcov-env.sh\nexec bats \"\$$@\"\n" >/tmp/run-bats.sh; \
		chmod +x /tmp/run-bats.sh; \
		rc=0; \
		env -u KCOV_BASH_XTRACEFD -u BASH_XTRACEFD -u BASH_ENV kcov \
			--bash-dont-parse-binary-dir \
			--bash-parse-files-in-dir=/app/scripts \
			--include-path=/app/scripts \
			--exclude-pattern=/app/tests,/app/.agents,/app/.git,/tmp \
			-l 80,95 "$$kcov_out" /tmp/run-bats.sh tests/bats/ >/tmp/bats-tap.log 2>/tmp/kcov-stderr.log || rc=$$?; \
		cat /tmp/bats-tap.log; \
		if [ "$$rc" -ne 0 ]; then \
			if ! grep -q "^not ok " /tmp/bats-tap.log 2>/dev/null; then tail -n 40 /tmp/kcov-stderr.log >&2; fi; \
			exit "$$rc"; \
		fi; \
		/usr/bin/python3 -c "import json, os, pathlib, re, sys; r = pathlib.Path(sys.argv[1]); out_xml = pathlib.Path(sys.argv[2]); xf = [p for p in sorted(r.rglob(\"cobertura.xml\")) if not p.parent.is_symlink()]; mxf = [p for p in xf if p.parent.name == \"kcov-merged\"]; src = (mxf[0] if mxf else xf[0]) if xf else None; src is None and sys.exit(1); raw = src.read_text(encoding=\"utf-8\"); (\"<!ENTITY\" in raw.upper() or re.search(r\"<!DOCTYPE[^>]*\[\", raw, flags=re.I)) and sys.exit(\"Anti-XXE rejected\"); san = re.sub(r\"<!DOCTYPE\s+coverage\s+[^\s[\]<>][^[\]<>]*>\r?\n?\", \"\", raw, flags=re.I); out_xml.write_text(san, encoding=\"utf-8\"); os.chmod(out_xml, 0o600); jf = [p for p in sorted(r.rglob(\"coverage.json\")) if not p.parent.is_symlink()]; mjf = [p for p in jf if p.parent.name == \"kcov-merged\"] or jf; ds = [json.loads(p.read_text(encoding=\"utf-8\")) for p in mjf]; tot = sum(int(d.get(\"total_lines\", 0)) for d in ds); cov = sum(int(d.get(\"covered_lines\", 0)) for d in ds); pct = (cov * 100.0 / tot) if tot > 0 else 0.0; print(f\"Cobertura kcov: {pct:.2f}% ({cov}/{tot} líneas, umbral >= 95.0%)\"); sys.exit(0 if pct >= 95.0 else 1)" "$$kcov_out" ".agents/.cache/coverage/bash.xml"'
	@echo "✅ [qa-bats] BATS + kcov OK."

qa-unit:
	@echo "🧪 [qa-unit] Pytest (>= 95% line & branch) en Docker efímero..."
	@mkdir -p .agents/.cache/coverage && chmod 0700 .agents/.cache .agents/.cache/coverage
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python \
		pytest --cov=src/fleet_sync --cov-branch --cov-fail-under=95 \
		--cov-report=term-missing --cov-report=xml:/app/.agents/.cache/coverage/python.xml \
		tests/ -q
	@$(MAKE) --no-print-directory qa-bats
	@echo "✅ [qa-unit] Python + Bash suites certificadas."

qa-all: qa-lint qa-unit
	@echo "✅ [qa-all] Suite completa QA-11X certificada."

qa-clean:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true
	@docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
		--cpus=1 --memory=256m --pids-limit=64 \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/work" -w /work "$(ALPINE_IMG)" \
		sh -c 'rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage .coverage.* .trivycache src/fleet_sync/__pycache__ tests/__pycache__ 2>/dev/null || true'
	@echo "🧹 [qa-clean] Cachés técnicas Nivel-1 eliminadas."

clean: qa-clean
