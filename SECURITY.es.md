<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🔒 Política de Seguridad — `qa-11x-fleet-sync`

## Versiones Soportadas

| Versión | Soportada |
| :--- | :--- |
| `0.1.0` | ✅ Sí |

## Controles Activos (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Cero exposición de `docker.sock`:** Ningún contenedor monta jamás `/var/run/docker.sock`. La verificación de imágenes candidatas se orquesta secuencialmente desde el wrapper Bash en el host con `--rm --restart=no --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`.
- **Compuerta de promoción *fail-closed*:** `rotate --apply` solo promueve digests registrados como `PASSED` en un caché `.agents/.cache/fleet-certification.json` vigente, íntegro por SHA-256 y coincidente con el `fleet-manifest.json` actual.
- **Contención de rutas (`SEC-PATH-01`):** El escaneo de repositorios rechaza enlaces simbólicos, rutas de exclusión absolutas y escapes `..` fuera de la raíz del repositorio.
- **Transporte OCI solo HTTPS:** El cliente OCI Registry v2 rechaza URLs, *realms* de autenticación y redirecciones no-HTTPS; las credenciales opcionales `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` se envían únicamente a `auth.docker.io` vía entorno y jamás se registran en logs ni argv.
- **Soberanía local (`QA-GIT-GATE-01`):** CI ejecuta solo pruebas en modo solo-lectura (`permissions: contents: read`, `persist-credentials: false`, Actions fijadas por SHA-40); no existen despliegues ni `git push` automáticos.

## Reporte de Vulnerabilidades

Reporta cualquier vulnerabilidad de seguridad en privado a `soporte@tecnoconsultores.net` antes de abrir un issue público.
