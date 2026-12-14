<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🤝 Contribuir a `qa-11x-fleet-sync`

> 🌐 **Idioma:** [🇺🇸 English (Canonical)](CONTRIBUTING.md) · **Español (Espejo 1:1)**

Gracias por contribuir a **`qa-11x-fleet-sync`** (`tecno-consultores/qa-11x-fleet-sync`), el verificador local-first de digests OCI, certificador de contratos runtime y rotador atómico `@sha256:` para la flota de contenedores QA-11X.

---

## 1. Invariantes del Repositorio y Directivas para Agentes IA

- **Motor Puro en Biblioteca Estándar Python 3.15 (`src/fleet_sync/`):** Mantén cero dependencias runtime de terceros, `mypy --strict`, Ruff `C901 <= 5` y `>= 95%` cobertura en líneas y ramas.
- **Cero `docker.sock` y Rotación Fail-Closed:** Nunca montes `/var/run/docker.sock` dentro de un contenedor. `scripts/fleet-sync.sh` orquesta `verify-contracts` secuencialmente en el host (`QA_MAX_CONCURRENT_CONTAINERS=1`), y `rotate --apply` promueve únicamente digests registrados como `PASSED` en `.agents/.cache/fleet-certification.json` bajo contención `SEC-PATH-01`.
- **Modo Ejecutable de Scripts (`QA-GIT-MODE-01`):** Mantén cada entrypoint `scripts/*.sh` ejecutable (`+x` en disco y `100755` en Git).
- **Agentes IA de Programación:** Los agentes autónomos deben seguir [AGENTS.md](AGENTS.md) y coordinar contratos `dist/fleet.lock.json` con `tecno-consultores/qa-11x-ecosystem`.

## 2. Cómo Proponer Cambios

1. **Especificación Antes del Código (SDD / EARS):** Las funcionalidades no triviales requieren una especificación EARS aprobada (`docs/specs/features/<slug>.spec.md`, `Status: APPROVED`) antes de implementarse; los cambios cross-repo se coordinan con `qa-11x-ecosystem/docs/specs/ecosystem/`.
2. **Co-evolución de Pruebas (`QA-TEST-SYNC-01`):** Actualiza las pruebas unitarias en Python (`>= 95%` cobertura en líneas y ramas) y las suites BATS + `kcov` rootless junto con cada cambio en el motor, el manifiesto o el wrapper.
3. **Paridad de Documentación Bilingüe:** Mantén sincronizados [README.es.md](README.es.md), [CHANGELOG.es.md](CHANGELOG.es.md), [ROADMAP.es.md](ROADMAP.es.md) y [TESTING.es.md](TESTING.es.md) con sus originales canónicos en inglés (`*.md`), sin enlaces rotos ni rutas absolutas de host (`SEC-06`).
4. **Soberanía Local (`QA-GIT-GATE-01`):** Usa Conventional Commits en inglés (`feat(fleet): ...`, `fix(rotator): ...`, `docs(fleet): ...`). La CI debe permanecer estrictamente solo-verificación; nunca añadas flujos de auto-push ni publicación.

## 3. Validación Offline Obligatoria (Rule Zero)

Ejecuta todos los linters, pruebas unitarias y suites BATS dentro de Docker efímero no-root (`--rm --restart=no --network none --cap-drop=ALL`, serializado `QA_MAX_CONCURRENT_CONTAINERS=1`), tal como se documenta en [TESTING.es.md](TESTING.es.md):

```bash
make qa-all
make qa-bats
make clean
```

## 4. Código de Conducta y Seguridad

- Todas las personas participantes deben cumplir nuestro [Código de Conducta](CODE_OF_CONDUCT.es.md).
- Reporta vulnerabilidades de forma privada siguiendo [SECURITY.es.md](SECURITY.es.md) en lugar de abrir issues públicos.
