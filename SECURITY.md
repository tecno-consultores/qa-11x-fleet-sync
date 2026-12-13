<!-- SPDX-License-Identifier: MIT -->
<!-- Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores) -->

# 🔒 Security Policy — `qa-11x-fleet-sync`

## Supported Versions

| Version | Supported |
| :--- | :--- |
| `0.1.0` | ✅ Yes |

## Active Controls (QA-11X / DISA STIG V6R5 / OWASP ASVS 5.0)

- **Zero `docker.sock` Exposure:** No container ever mounts `/var/run/docker.sock`. Candidate container verification is orchestrated sequentially by the host Bash wrapper with `--rm --restart=no --network none --read-only --cap-drop=ALL --security-opt=no-new-privileges:true`.
- **Fail-Closed Promotion Gate:** `rotate --apply` promotes only digests recorded as `PASSED` in a SHA-256-verified, unexpired `.agents/.cache/fleet-certification.json` cache matching the current `fleet-manifest.json`.
- **Path Containment (`SEC-PATH-01`):** Repository scanning rejects symlinks, absolute skip paths, and `..` traversal outside repository boundaries.
- **HTTPS-Only Registry Transport:** OCI Registry v2 traffic rejects non-HTTPS URLs, non-HTTPS auth realms, and non-HTTPS redirects; optional `DOCKERHUB_USERNAME`/`DOCKERHUB_TOKEN` credentials are sent exclusively to `auth.docker.io` via env and never printed to logs or argv.
- **Local Sovereignty (`QA-GIT-GATE-01`):** CI executes read-only tests (`permissions: contents: read`, `persist-credentials: false`, SHA-40 pinned actions); no automated deployments or remote pushes exist.

## Reporting a Vulnerability

Please report security vulnerabilities privately to `soporte@tecnoconsultores.net` before opening a public issue.
