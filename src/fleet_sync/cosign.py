# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Offline Cosign v3 detached `.cosign.bundle` sidecar signing & OCI verification (M49)."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess  # nosec B404
import tempfile
from pathlib import Path
from typing import Any

from fleet_sync.manifest import FleetManifest, ManifestError, load_strict_json, write_text_atomic

COSIGN_SIDECAR_SUFFIX = ".cosign.bundle"
COSIGN_BIN_ENV = "QA11X_COSIGN_BIN"
COSIGN_TIMEOUT_SECONDS = 60
_DIGEST_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_OFFLINE_SIGNING_CONFIG = (
    '{"mediaType":"application/vnd.dev.sigstore.signingconfig.v0.2+json",'
    '"rekorTlogConfig":{},"tsaConfig":{}}\n'
)


def sidecar_cosign_path(lockfile_path: Path) -> Path:
    """Return canonical detached `.cosign.bundle` path for a lockfile."""
    return lockfile_path.with_name(f"{lockfile_path.name}{COSIGN_SIDECAR_SUFFIX}")


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _resolve_cosign_binary() -> str:
    candidate = os.environ.get(COSIGN_BIN_ENV) or "cosign"
    resolved = shutil.which(candidate)
    if not resolved:
        raise ManifestError(
            "[QA-COSIGN-NO-BIN] 'cosign' binary not found on PATH "
            "(run inside pinned sinfallas/base-python-uv:3.15)."
        )
    if not Path(resolved).name.startswith("cosign"):
        raise ManifestError(
            f"[QA-COSIGN-INVALID-BIN] Untrusted {COSIGN_BIN_ENV} executable rejected: {candidate!r}"
        )
    return resolved


def _find_git_root(path: Path) -> Path | None:
    cur = path if path.is_dir() else path.parent
    for parent in (cur, *cur.parents):
        if (parent / ".git").exists():
            return parent
    return None


def _is_inside_roots(resolved: Path, roots: tuple[Path, ...]) -> bool:
    return any(resolved.is_relative_to(root.resolve()) for root in roots)


def assert_private_key_safe(key_path: Path, forbidden_roots: tuple[Path, ...] = ()) -> Path:
    """Fail closed if private PEM key is symlinked, missing, or inside a repo/worktree."""
    if key_path.is_symlink():
        raise ManifestError(f"[SEC-PATH-01] Symlink private key rejected: {key_path}")
    resolved = key_path.resolve()
    if not resolved.is_file():
        raise ManifestError(f"[QA-COSIGN-NO-KEY] Private key file not found: {key_path}")
    if _is_inside_roots(resolved, forbidden_roots) or _find_git_root(resolved) is not None:
        raise ManifestError(
            "[QA-COSIGN-KEY-IN-REPO] Private key must reside outside repositories/Git worktrees."
        )
    return resolved


def _resolve_pub_key(pub_key: Path) -> Path:
    if pub_key.is_symlink():
        raise ManifestError(f"[SEC-PATH-01] Symlink public key rejected: {pub_key}")
    resolved = pub_key.resolve()
    if not resolved.is_file():
        raise ManifestError(f"[QA-COSIGN-NO-PUB] Public key file not found: {pub_key}")
    return resolved


def _redact_cosign_output(text: str, env: dict[str, str]) -> str:
    secret = env.get("COSIGN_PASSWORD", "")
    if secret and secret in text:
        return text.replace(secret, "[REDACTED]")
    return text


def _run_cosign(args: list[str], extra_env: dict[str, str] | None = None) -> tuple[int, str]:
    env = os.environ.copy()
    if extra_env:
        env.update(extra_env)
    try:
        proc = subprocess.run(  # nosec B603
            args,
            capture_output=True,
            text=True,
            check=False,
            env=env,
            timeout=COSIGN_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        return 124, f"cosign timed out after {COSIGN_TIMEOUT_SECONDS}s"
    raw = (proc.stderr or proc.stdout).strip()
    return proc.returncode, _redact_cosign_output(raw, env)


def _invoke_sign_blob(artifact: Path, safe_key: Path, cosign_bin: str) -> str:
    with tempfile.TemporaryDirectory(prefix="fleet-cosign-") as tmp_dir:
        tmp_root = Path(tmp_dir)
        cfg_path = tmp_root / "signing-config.json"
        cfg_path.write_text(_OFFLINE_SIGNING_CONFIG, encoding="utf-8")
        raw_bundle = tmp_root / "out.cosign.bundle"
        cmd = [
            cosign_bin,
            "sign-blob",
            "--yes",
            "--key",
            str(safe_key),
            "--signing-config",
            str(cfg_path),
            "--bundle",
            str(raw_bundle),
            "--",
            str(artifact),
        ]
        pass_env = {"COSIGN_PASSWORD": os.environ.get("COSIGN_PASSWORD", "")}
        rc, detail = _run_cosign(cmd, pass_env)
        if rc != 0 or not raw_bundle.is_file():
            raise ManifestError(f"[QA-COSIGN-SIGN-FAILED] {detail or f'exit {rc}'}")
        return raw_bundle.read_text(encoding="utf-8")


def _assert_valid_lockfile_target(lockfile_path: Path) -> None:
    if lockfile_path.is_symlink() or not lockfile_path.is_file():
        raise ManifestError(f"[SEC-PATH-01] Invalid lockfile target for signing: {lockfile_path}")


def sign_lockfile_cosign(
    lockfile_path: Path,
    key_path: Path,
    forbidden_roots: tuple[Path, ...] = (),
) -> Path:
    """Sign `fleet.lock.json` offline producing `.cosign.bundle` without mutating lockfile (I1)."""
    _assert_valid_lockfile_target(lockfile_path)
    safe_key = assert_private_key_safe(key_path, forbidden_roots)
    cosign_bin = _resolve_cosign_binary()
    before_sha = _sha256_file(lockfile_path)
    payload = _invoke_sign_blob(lockfile_path, safe_key, cosign_bin)
    parsed = load_strict_json(payload, source=sidecar_cosign_path(lockfile_path).name)
    if not isinstance(parsed, dict):
        raise ManifestError("[QA-COSIGN-INVALID] Cosign bundle root must be a JSON object")
    sidecar = sidecar_cosign_path(lockfile_path)
    write_text_atomic(sidecar, json.dumps(parsed, indent=2) + "\n", mode=0o644)
    if _sha256_file(lockfile_path) != before_sha:
        raise ManifestError("[I1] fleet.lock.json mutated during offline Cosign signing")
    return sidecar


def _load_cosign_inputs(sidecar: Path, pub_key: Path) -> tuple[Path, str]:
    safe_pub = _resolve_pub_key(pub_key)
    cosign_bin = _resolve_cosign_binary()
    doc = load_strict_json(sidecar.read_text(encoding="utf-8"), source=sidecar.name)
    if not isinstance(doc, dict):
        raise ManifestError(f"[QA-COSIGN-INVALID] {sidecar.name} root must be a JSON object")
    return safe_pub, cosign_bin


def _verify_existing_sidecar(
    lockfile_path: Path, sidecar: Path, pub_key: Path
) -> tuple[str, list[str]]:
    if sidecar.is_symlink():
        return ("invalid", [f"[SEC-PATH-01] Symlink sidecar rejected: {sidecar}"])
    try:
        safe_pub, cosign_bin = _load_cosign_inputs(sidecar, pub_key)
    except (ManifestError, OSError) as exc:
        return ("invalid", [str(exc)])
    cmd = [
        cosign_bin,
        "verify-blob",
        "--key",
        str(safe_pub),
        "--bundle",
        str(sidecar),
        "--insecure-ignore-tlog=true",
        "--",
        str(lockfile_path),
    ]
    rc, detail = _run_cosign(cmd)
    if rc != 0:
        return ("invalid", [f"[QA-COSIGN-VERIFY-FAILED] {detail or f'exit {rc}'}"])
    return ("verified", [])


def _eval_absent_cosign(pub_key: Path | None, require_cosign: bool) -> tuple[str, list[str]]:
    if require_cosign or pub_key is not None:
        return ("missing", ["[QA-COSIGN-MISSING] Detached .cosign.bundle sidecar required"])
    return ("unsigned", [])


def verify_lockfile_cosign(
    lockfile_path: Path,
    pub_key: Path | None = None,
    *,
    require_cosign: bool = False,
) -> tuple[str, list[str]]:
    """Verify optional detached `.cosign.bundle` sidecar on `fleet.lock.json` fail-closed."""
    sidecar = sidecar_cosign_path(lockfile_path)
    if not sidecar.exists() and not sidecar.is_symlink():
        return _eval_absent_cosign(pub_key, require_cosign)
    if pub_key is None:
        if require_cosign:
            return ("missing_key", ["[QA-COSIGN-NO-PUB] --require-cosign requires --cosign-pub"])
        return ("present_unverified", [])
    return _verify_existing_sidecar(lockfile_path, sidecar, pub_key)


def _verify_single_oci_image(
    img_id: str, repo: str, digest: str, ctx: tuple[Path, str]
) -> dict[str, Any]:
    if not _DIGEST_RE.match(digest):
        raise ManifestError(
            f"[QA-COSIGN-UNPINNED] Image '{img_id}' digest is not pinned @sha256: {digest}"
        )
    safe_pub, cosign_bin = ctx
    ref = f"{repo}@{digest}"
    cmd = [
        cosign_bin,
        "verify",
        "--key",
        str(safe_pub),
        "--private-infrastructure=true",
        "--",
        ref,
    ]
    rc, detail = _run_cosign(cmd)
    err = "" if rc == 0 else (detail or f"exit {rc}")
    return {"id": img_id, "image_ref": ref, "verified": rc == 0, "error": err}


def verify_oci_images_cosign(manifest: FleetManifest, pub_key: Path) -> list[dict[str, Any]]:
    """Verify pinned `@sha256:` OCI image signatures using `cosign verify` (read-only)."""
    ctx = (_resolve_pub_key(pub_key), _resolve_cosign_binary())
    ordered = sorted(manifest.images, key=lambda item: item.id)
    return [_verify_single_oci_image(spec.id, spec.repo, spec.digest, ctx) for spec in ordered]
