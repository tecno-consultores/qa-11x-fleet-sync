# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Rule Zero Makefile — 100% ephemeral non-root Docker execution.

.PHONY: help qa-lint qa-unit qa-bats qa-lab qa-mutation build-deb qa-all qa-clean clean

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
	@echo "  make qa-bats     - BATS-core + rootless kcov (>=95% cov)"
	@echo "  make qa-lab      - Embedded offline laboratory (trimodal + mutants, <60s, Zero-Footprint)"
	@echo "  make qa-mutation - Offline mutmut mutation testing (MSI >= 80%)"
	@echo "  make build-deb   - Local Rule Zero Debian/Ubuntu .deb packaging (Architecture: all) + SHA256SUMS + smoke"
	@echo "  make qa-all      - Full local QA verification (qa-lint + qa-unit)"
	@echo "  make qa-clean    - Remove Level-1 technical caches (preserves reports and Docker images)"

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
		--ignore=tests/lab tests/ -q
	@$(MAKE) --no-print-directory qa-bats
	@echo "✅ [qa-unit] Python + Bash suites certificadas."

qa-lab:
	@echo "🧪 [qa-lab] Laboratorio embebido offline (trimodal + mutantes, < 60s, Zero-Footprint)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python \
		python3 tests/lab/verify_lab.py
	@echo "✅ [qa-lab] Laboratorio embebido offline certificado (Zero-Footprint)."

qa-mutation:
	@echo "👽 [qa-mutation] Pruebas de mutación offline (mutmut, MSI >= 80%) en Docker efímero..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e PYTHONPATH="" -e PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 qa-python bash -euo pipefail -c '\
		work="/tmp/mutmut-work"; \
		rm -rf "$$work" && mkdir -p "$$work"; \
		cp pyproject.toml fleet-manifest.json .qa-11x.json "$$work/"; \
		cp -r architecture src tests "$$work/"; \
		rm -rf "$$work/tests/bats" "$$work/tests/lab"; \
		cd "$$work"; \
		mutmut run || true; \
		res_file="/tmp/mutmut-results.txt"; \
		(mutmut results --all true >"$$res_file" 2>&1 || mutmut results >"$$res_file" 2>&1); \
		python3 -c "import re, sys; raw = sys.stdin.read(); keys = (\"killed\", \"survived\", \"timeout\", \"suspicious\", \"skipped\", \"not checked\", \"caught by type check\", \"no tests\"); alias = {\"not checked\": \"not_checked\", \"not_checked\": \"not_checked\", \"caught by type check\": \"killed\", \"no tests\": \"survived\"}; c = {\"killed\": 0, \"survived\": 0, \"timeout\": 0, \"suspicious\": 0, \"skipped\": 0, \"not_checked\": 0}; [c.__setitem__(alias.get(k, k), c[alias.get(k, k)] + 1) for ln in raw.splitlines() for k in (next((x for x in keys if ln.strip().lower().endswith(\": \" + x) or ln.strip().lower().endswith(\" \" + x)), None),) if k]; sum(c.values()) == 0 and [c.__setitem__(alias.get(k, k), c[alias.get(k, k)] + int(m.group(1))) for k in keys for m in re.finditer(r\"^\s*\" + re.escape(k) + r\"\s*:\s*(\d+)\s*(?:\r?\n|\Z)\", raw, re.I | re.M)]; k, sv, sp, to = c[\"killed\"], c[\"survived\"], c[\"suspicious\"], c[\"timeout\"]; ev = k + sv + sp; ev <= 0 and sys.exit(\"0 evaluable mutants\"); msi = (k / ev) * 100.0; tag = \"PASS\" if msi >= 80.0 else \"FAIL\"; print(f\"[qa-mutation] {tag} MSI={msi:.2f}% (min=80.0% | killed={k}, survived={sv}, suspicious={sp}, timeout={to})\"); sys.exit(0 if msi >= 80.0 else 1)" <"$$res_file"'
	@echo "✅ [qa-mutation] Compuerta de mutación >= 80% MSI certificada."

build-deb:
	@echo "📦 [build-deb] Empaquetado local .deb (Architecture: all) + SHA256SUMS en Docker efímero..."
	@mkdir -p dist
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python bash -euo pipefail -c '\
		ver="$$(python3 -c "import tomllib; print(tomllib.load(open(\"pyproject.toml\", \"rb\"))[\"project\"][\"version\"])")"; \
		stage="/tmp/deb-stage"; \
		rm -rf "$$stage"; \
		mkdir -p "$$stage/DEBIAN" "$$stage/usr/bin" \
			"$$stage/usr/share/qa-11x-fleet-sync/src/fleet_sync" \
			"$$stage/usr/share/qa-11x-fleet-sync/scripts"; \
		sed "s/@VERSION@/$$ver/g" packaging/deb/control.in >"$$stage/DEBIAN/control"; \
		chmod 0644 "$$stage/DEBIAN/control"; \
		cp src/fleet_sync/*.py "$$stage/usr/share/qa-11x-fleet-sync/src/fleet_sync/"; \
		chmod 0644 "$$stage/usr/share/qa-11x-fleet-sync/src/fleet_sync/"*.py; \
		cp scripts/fleet-sync.sh "$$stage/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh"; \
		chmod 0755 "$$stage/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh"; \
		cp fleet-manifest.json LICENSE README.md README.es.md "$$stage/usr/share/qa-11x-fleet-sync/"; \
		chmod 0644 "$$stage/usr/share/qa-11x-fleet-sync/fleet-manifest.json" "$$stage/usr/share/qa-11x-fleet-sync/LICENSE" "$$stage/usr/share/qa-11x-fleet-sync/README.md" "$$stage/usr/share/qa-11x-fleet-sync/README.es.md"; \
		ln -s "../share/qa-11x-fleet-sync/scripts/fleet-sync.sh" "$$stage/usr/bin/qa-11x-fleet-sync"; \
		deb_name="qa-11x-fleet-sync_$${ver}_all.deb"; \
		dpkg-deb --build --root-owner-group "$$stage" "dist/$${deb_name}"; \
		(cd dist && sha256sum "$${deb_name}" > SHA256SUMS); \
		rm -rf "$$stage"'
	@echo "🧪 [build-deb] Smoke test offline de instalación .deb en Docker efímero..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-bash bash -euo pipefail -c '\
		(cd dist && sha256sum -c SHA256SUMS); \
		deb_file="$$(awk "{print \$$2}" dist/SHA256SUMS | head -n 1)"; \
		info="$$(dpkg-deb --info "dist/$${deb_file}")"; \
		printf "%s\n" "$$info" | grep -q "Architecture: all"; \
		printf "%s\n" "$$info" | grep -q "Recommends: docker.io | docker-ce-cli"; \
		contents="$$(dpkg-deb --contents "dist/$${deb_file}")"; \
		printf "%s\n" "$$contents" | grep -q "/usr/bin/qa-11x-fleet-sync"; \
		printf "%s\n" "$$contents" | grep -q "/usr/share/qa-11x-fleet-sync/fleet-manifest.json"; \
		smoke="/tmp/deb-smoke"; rm -rf "$$smoke" && mkdir -p "$$smoke"; \
		dpkg-deb -x "dist/$${deb_file}" "$$smoke"; \
		test -L "$$smoke/usr/bin/qa-11x-fleet-sync"; \
		test -x "$$smoke/usr/bin/qa-11x-fleet-sync"; \
		resolved="$$(readlink -f "$$smoke/usr/bin/qa-11x-fleet-sync")"; \
		test "$$resolved" = "$$smoke/usr/share/qa-11x-fleet-sync/scripts/fleet-sync.sh"; \
		"$$smoke/usr/bin/qa-11x-fleet-sync" --help | grep -q "export-lock"; \
		rm -rf "$$smoke"'
	@echo "✅ [build-deb] Paquete .deb y SHA256SUMS verificados offline."

qa-all: qa-lint qa-unit
	@echo "✅ [qa-all] Suite completa QA-11X certificada."

qa-clean:
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" down --remove-orphans >/dev/null 2>&1 || true
	@docker run --rm --restart=no --network none --cap-drop=ALL --security-opt=no-new-privileges:true \
		--cpus=1 --memory=256m --pids-limit=64 \
		-u "$(QA_UID):$(QA_GID)" -e HOME=/tmp \
		-v "$(PROJECT_DIR):/work" -w /work "$(ALPINE_IMG)" \
		sh -c 'rm -rf .pytest_cache .mypy_cache .ruff_cache .coverage .coverage.* .trivycache mutants .mutmut-cache src/fleet_sync/__pycache__ tests/__pycache__ tests/lab/__pycache__ 2>/dev/null || true'
	@echo "🧹 [qa-clean] Cachés técnicas Nivel-1 eliminadas."

clean: qa-clean
