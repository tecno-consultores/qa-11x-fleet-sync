# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)
# Rule Zero Makefile — 100% ephemeral non-root Docker execution.

.PHONY: help qa-lint qa-unit qa-bats qa-lab qa-mutation verify-deb-payload qa-all qa-clean clean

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
	@echo "  make verify-deb-payload - Verify Launchpad.net manual deb payload MANIFEST.json (zero .deb built)"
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
			--exclude-pattern=/app/tests,/app/.agents,/app/.git,/tmp,/app/scripts/actualizar-grafos-graphify.sh \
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
	@echo "🧪 [qa-lab] Laboratorio embebido offline (QA-LAB-11X-STD + mutantes, < 60s, Zero-Footprint)..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python \
		python3 tests/lab/run-lab.py --json
	@echo "✅ [qa-lab] Laboratorio embebido offline certificado (Zero-Footprint)."

qa-mutation:
	@echo "👽 [qa-mutation] Pruebas de mutación offline (mutmut, MSI >= 80%) en Docker efímero..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" -e PYTHONPATH="" -e PYTEST_DISABLE_PLUGIN_AUTOLOAD=1 qa-python bash -euo pipefail -c '\
		work="/tmp/mutmut-work"; \
		rm -rf "$$work" && mkdir -p "$$work"; \
		cp pyproject.toml fleet-manifest.json .qa-11x.json LICENSE "$$work/"; \
		cp -r architecture packaging scripts src tests "$$work/"; \
		rm -rf "$$work/tests/bats" "$$work/tests/lab"; \
		cd "$$work"; \
		mutmut run || true; \
		res_file="/tmp/mutmut-results.txt"; \
		(mutmut results --all true >"$$res_file" 2>&1 || mutmut results >"$$res_file" 2>&1); \
		python3 -c "import re, sys; raw = sys.stdin.read(); keys = (\"killed\", \"survived\", \"timeout\", \"suspicious\", \"skipped\", \"not checked\", \"caught by type check\", \"no tests\"); alias = {\"not checked\": \"not_checked\", \"not_checked\": \"not_checked\", \"caught by type check\": \"killed\", \"no tests\": \"survived\"}; c = {\"killed\": 0, \"survived\": 0, \"timeout\": 0, \"suspicious\": 0, \"skipped\": 0, \"not_checked\": 0}; [c.__setitem__(alias.get(k, k), c[alias.get(k, k)] + 1) for ln in raw.splitlines() for k in (next((x for x in keys if ln.strip().lower().endswith(\": \" + x) or ln.strip().lower().endswith(\" \" + x)), None),) if k]; sum(c.values()) == 0 and [c.__setitem__(alias.get(k, k), c[alias.get(k, k)] + int(m.group(1))) for k in keys for m in re.finditer(r\"^\s*\" + re.escape(k) + r\"\s*:\s*(\d+)\s*(?:\r?\n|\Z)\", raw, re.I | re.M)]; k, sv, sp, to = c[\"killed\"], c[\"survived\"], c[\"suspicious\"], c[\"timeout\"]; ev = k + sv + sp; ev <= 0 and sys.exit(\"0 evaluable mutants\"); msi = (k / ev) * 100.0; tag = \"PASS\" if msi >= 80.0 else \"FAIL\"; print(f\"[qa-mutation] {tag} MSI={msi:.2f}% (min=80.0% | killed={k}, survived={sv}, suspicious={sp}, timeout={to})\"); sys.exit(0 if msi >= 80.0 else 1)" <"$$res_file"'
	@echo "✅ [qa-mutation] Compuerta de mutación >= 80% MSI certificada."

verify-deb-payload:
	@echo "📦 [verify-deb-payload] Verificando MANIFEST.json (Launchpad.net manual, 0 .deb) en Docker efímero..."
	@docker compose --project-directory "$(PROJECT_DIR)" -f "$(COMPOSE_FILE)" run --rm -T -u "$(QA_UID):$(QA_GID)" qa-python bash -euo pipefail -c '\
		printf "%s\n" \
			"import json, pathlib, shutil, stat, subprocess" \
			"def no_dups(pairs):" \
			"    out = {}" \
			"    for k, v in pairs:" \
			"        if k in out:" \
			"            raise ValueError(f\"Duplicate key: {k}\")" \
			"        out[k] = v" \
			"    return out" \
			"root = pathlib.Path(\".\").resolve()" \
			"assert not (root / \"packaging/deb\").exists(), \"Legacy packaging/deb still present\"" \
			"assert not list(root.rglob(\"*.deb\")), \"Built .deb artifacts are forbidden\"" \
			"mf = root / \"packaging/deb-payloads/qa-11x-fleet-sync/MANIFEST.json\"" \
			"doc = json.loads(mf.read_text(encoding=\"utf-8\"), object_pairs_hook=no_dups)" \
			"assert doc.get(\"policy\") == \"manual-launchpad-ppa-only\"" \
			"assert doc.get(\"package\") == \"qa-11x-fleet-sync\"" \
			"assert doc.get(\"architecture\") == \"all\"" \
			"for key in (\"depends\", \"recommends\", \"conflicts\", \"symlinks\", \"files\"):" \
			"    assert isinstance(doc.get(key), list), f\"Missing list: {key}\"" \
			"assert doc[\"files\"], \"Empty files list\"" \
			"git_bin = shutil.which(\"git\") if (root / \".git\").exists() else None" \
			"sources, dests = set(), set()" \
			"for entry in doc[\"files\"]:" \
			"    src_rel, dest, mode = entry[\"source\"], entry[\"destination\"], entry[\"mode\"]" \
			"    assert not src_rel.startswith(\"/\") and \"..\" not in pathlib.PurePosixPath(src_rel).parts" \
			"    assert dest.startswith(\"/\") and mode in {\"0755\", \"0644\"}" \
			"    raw = root / src_rel" \
			"    assert not raw.is_symlink(), f\"Symlink forbidden in payload: {src_rel}\"" \
			"    src = raw.resolve()" \
			"    assert src.is_relative_to(root) and src.is_file(), f\"Missing payload: {src_rel}\"" \
			"    assert bool(src.stat().st_mode & stat.S_IXUSR) == (mode == \"0755\"), f\"Disk mode mismatch: {src_rel}\"" \
			"    if git_bin:" \
			"        out = subprocess.check_output([git_bin, \"-c\", f\"safe.directory={root}\", \"ls-files\", \"-s\", \"--\", src_rel], cwd=root, text=True).strip()" \
			"        if out:" \
			"            want = \"100755\" if mode == \"0755\" else \"100644\"" \
			"            assert out.split()[0] == want, f\"Git mode mismatch: {src_rel}\"" \
			"    sources.add(src_rel)" \
			"    dests.add(dest)" \
			"for sym in doc[\"symlinks\"]:" \
			"    assert sym[\"link\"].startswith(\"/\") and sym[\"target\"] in dests, f\"Invalid symlink: {sym}\"" \
			"for p in sorted(root.glob(\"src/fleet_sync/*.py\")):" \
			"    rel = p.relative_to(root).as_posix()" \
			"    assert rel in sources, f\"Undeclared payload file: {rel}\"" \
			"policy = doc[\"policy\"]" \
			"print(f\"Verified {len(sources)} Launchpad payload files (policy={policy}, 0 .deb built)\")" \
		| python3 -'
	@echo "✅ [verify-deb-payload] MANIFEST.json verificado offline (Launchpad.net manual)."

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
