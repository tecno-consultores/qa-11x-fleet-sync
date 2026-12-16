# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Offline unit & integration tests for M49 Cosign detached sidecars and OCI verification."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
from pathlib import Path
from typing import Any

import pytest

from fleet_sync.cli import main
from fleet_sync.cosign import (
    assert_private_key_safe,
    sidecar_cosign_path,
    sign_lockfile_cosign,
    verify_lockfile_cosign,
    verify_oci_images_cosign,
)
from fleet_sync.manifest import FleetManifest, ImageSpec, ManifestError, TrivyGate

REPO_ROOT = Path(__file__).resolve().parent.parent
LIVE_MANIFEST = REPO_ROOT / "fleet-manifest.json"


def _generate_keypair(key_dir: Path) -> tuple[Path, Path]:
    key_dir.mkdir(parents=True, exist_ok=True)
    cosign_bin = shutil.which("cosign")
    assert cosign_bin is not None
    env = os.environ.copy()
    env["COSIGN_PASSWORD"] = ""
    subprocess.run(
        [cosign_bin, "generate-key-pair"],
        cwd=str(key_dir),
        env=env,
        check=True,
        capture_output=True,
        text=True,
    )
    return key_dir / "cosign.key", key_dir / "cosign.pub"


@pytest.mark.skipif(shutil.which("cosign") is None, reason="cosign binary required")
def test_export_and_verify_lock_cosign_roundtrip_i1_byte_identical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """export-lock --cosign-key emits detached sidecar preserving fleet.lock.json bytes (I1)."""
    priv_key, pub_key = _generate_keypair(tmp_path / "keys-a")
    _other_priv, other_pub = _generate_keypair(tmp_path / "keys-b")

    lock_unsigned = tmp_path / "out-u" / "fleet.lock.json"
    lock_signed = tmp_path / "out-s" / "fleet.lock.json"
    cache_miss = tmp_path / "missing-cert.json"

    assert (
        main(
            [
                "export-lock",
                "--manifest",
                str(LIVE_MANIFEST),
                "--group",
                "qa-11x",
                "--output",
                str(lock_unsigned),
                "--cache-file",
                str(cache_miss),
                "--json",
            ]
        )
        == 0
    )
    res_u = json.loads(capsys.readouterr().out)
    assert "cosign_sidecar_path" not in res_u

    assert (
        main(
            [
                "export-lock",
                "--manifest",
                str(LIVE_MANIFEST),
                "--group",
                "qa-11x",
                "--output",
                str(lock_signed),
                "--cache-file",
                str(cache_miss),
                "--cosign-key",
                str(priv_key),
                "--json",
            ]
        )
        == 0
    )
    res_s = json.loads(capsys.readouterr().out)
    assert res_s["lockfile_sha256"] == res_u["lockfile_sha256"]
    assert lock_signed.read_bytes() == lock_unsigned.read_bytes()
    assert Path(res_s["cosign_sidecar_path"]).is_file()

    # Verify lockfile with valid public key -> exit 0
    assert (
        main(
            [
                "verify-lock",
                "--lockfile",
                str(lock_signed),
                "--cosign-pub",
                str(pub_key),
                "--require-cosign",
                "--json",
            ]
        )
        == 0
    )
    v_ok = json.loads(capsys.readouterr().out)
    assert v_ok["valid"] is True
    assert v_ok["cosign_status"] == "verified"

    # Human text mode verify-lock PASS & backward compatible unsigned
    assert main(["verify-lock", "--lockfile", str(lock_unsigned)]) == 0
    assert "OK" in capsys.readouterr().out
    assert main(["verify-lock", "--lockfile", str(lock_signed)]) == 0
    assert "present_unverified" in capsys.readouterr().out

    # --require-cosign without --cosign-pub fails closed
    assert main(["verify-lock", "--lockfile", str(lock_signed), "--require-cosign"]) == 1
    assert "FAILED" in capsys.readouterr().out

    # Wrong pub key fails closed
    assert (
        main(
            [
                "verify-lock",
                "--lockfile",
                str(lock_signed),
                "--cosign-pub",
                str(other_pub),
                "--json",
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["cosign_status"] == "invalid"

    # 1-byte tamper in .cosign.bundle fails closed
    sc = sidecar_cosign_path(lock_signed)
    sc_doc = json.loads(sc.read_text(encoding="utf-8"))
    sig = str(sc_doc["messageSignature"]["signature"])
    sc_doc["messageSignature"]["signature"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    sc.write_text(json.dumps(sc_doc), encoding="utf-8")
    status_tamper, errs_tamper = verify_lockfile_cosign(lock_signed, pub_key, require_cosign=True)
    assert status_tamper == "invalid"
    assert errs_tamper


def test_cosign_security_guards_and_oci_verify_cli(
    tmp_path: Path, monkeypatch: Any, capsys: pytest.CaptureFixture[str]
) -> None:
    """Cover in-repo key rejection, symlinks, missing bin, I1 guard, and verify-cosign CLI."""
    ext_key = tmp_path / "ext.key"
    ext_key.write_text("KEY\n", encoding="utf-8")
    ext_pub = tmp_path / "ext.pub"
    ext_pub.write_text("PUB\n", encoding="utf-8")

    sym_key = tmp_path / "sym.key"
    sym_key.symlink_to(ext_key)
    with pytest.raises(ManifestError, match="SEC-PATH-01"):
        assert_private_key_safe(sym_key)
    with pytest.raises(ManifestError, match="QA-COSIGN-NO-KEY"):
        assert_private_key_safe(tmp_path / "missing.key")

    repo_dir = tmp_path / "git-repo"
    (repo_dir / ".git").mkdir(parents=True)
    in_git = repo_dir / "leak.key"
    in_git.write_text("KEY\n", encoding="utf-8")
    with pytest.raises(ManifestError, match="QA-COSIGN-KEY-IN-REPO"):
        assert_private_key_safe(in_git)

    lock = tmp_path / "fleet.lock.json"
    lock.write_text('{"schema_version":"1.0"}\n', encoding="utf-8")
    sym_lock = tmp_path / "sym.lock.json"
    sym_lock.symlink_to(lock)
    with pytest.raises(ManifestError, match="SEC-PATH-01"):
        sign_lockfile_cosign(sym_lock, ext_key)

    # Absent sidecar with --require-cosign
    st_miss, err_miss = verify_lockfile_cosign(lock, require_cosign=True)
    assert st_miss == "missing" and err_miss

    # Symlink sidecar + non-dict sidecar + bad/symlink pub
    sc = sidecar_cosign_path(lock)
    outside = tmp_path / "outside.bundle"
    outside.write_text("{}\n", encoding="utf-8")
    sc.symlink_to(outside)
    st_sym, _ = verify_lockfile_cosign(lock, ext_pub)
    assert st_sym == "invalid"
    sc.unlink()

    sc.write_text("[]\n", encoding="utf-8")
    st_arr, _ = verify_lockfile_cosign(lock, ext_pub)
    assert st_arr == "invalid"

    sym_pub = tmp_path / "sym.pub"
    sym_pub.symlink_to(ext_pub)
    st_sp, _ = verify_lockfile_cosign(lock, sym_pub)
    assert st_sp == "invalid"
    st_mp, _ = verify_lockfile_cosign(lock, tmp_path / "absent.pub")
    assert st_mp == "invalid"

    # Missing cosign binary
    monkeypatch.setenv("QA11X_COSIGN_BIN", "nonexistent-cosign-bin-xyz")
    with pytest.raises(ManifestError, match="QA-COSIGN-NO-BIN"):
        sign_lockfile_cosign(lock, ext_key)
    monkeypatch.delenv("QA11X_COSIGN_BIN", raising=False)

    # Stubbed cosign failures: sign fail, non-dict bundle, I1 tamper
    fail_stub = tmp_path / "c-fail.sh"
    fail_stub.write_text("#!/bin/sh\necho err >&2\nexit 1\n", encoding="utf-8")
    fail_stub.chmod(0o755)
    monkeypatch.setenv("QA11X_COSIGN_BIN", str(fail_stub))
    with pytest.raises(ManifestError, match="QA-COSIGN-SIGN-FAILED"):
        sign_lockfile_cosign(lock, ext_key)

    arr_stub = tmp_path / "c-arr.sh"
    arr_stub.write_text(
        "#!/bin/sh\n"
        "while [ $# -gt 0 ]; do\n"
        '  if [ "$1" = "--bundle" ]; then echo "[]" > "$2"; shift 2; else shift; fi\n'
        "done\n",
        encoding="utf-8",
    )
    arr_stub.chmod(0o755)
    monkeypatch.setenv("QA11X_COSIGN_BIN", str(arr_stub))
    with pytest.raises(ManifestError, match="JSON object"):
        sign_lockfile_cosign(lock, ext_key)

    mut_stub = tmp_path / "c-mut.sh"
    mut_stub.write_text(
        "#!/bin/sh\n"
        'out=""; last=""\n'
        'for a in "$@"; do\n'
        '  if [ "$last" = "--bundle" ]; then out="$a"; fi\n'
        '  last="$a"\n'
        "done\n"
        'echo "{}" > "$out"\n'
        'echo "mut" >> "$last"\n',
        encoding="utf-8",
    )
    mut_stub.chmod(0o755)
    monkeypatch.setenv("QA11X_COSIGN_BIN", str(mut_stub))
    with pytest.raises(ManifestError, match="I1"):
        sign_lockfile_cosign(lock, ext_key)

    # verify-cosign CLI: pass stub, fail stub, and unpinned digest rejection
    ok_stub = tmp_path / "c-ok.sh"
    ok_stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    ok_stub.chmod(0o755)
    monkeypatch.setenv("QA11X_COSIGN_BIN", str(ok_stub))
    assert (
        main(
            [
                "verify-cosign",
                "--manifest",
                str(LIVE_MANIFEST),
                "--group",
                "qa-11x",
                "--pub",
                str(ext_pub),
                "--json",
            ]
        )
        == 0
    )
    vc_ok = json.loads(capsys.readouterr().out)
    assert vc_ok["valid"] is True and vc_ok["verified"] == vc_ok["total"]

    assert (
        main(
            [
                "verify-cosign",
                "--manifest",
                str(LIVE_MANIFEST),
                "--group",
                "qa-11x",
                "--pub",
                str(ext_pub),
            ]
        )
        == 0
    )
    assert "[verify-cosign]" in capsys.readouterr().out

    monkeypatch.setenv("QA11X_COSIGN_BIN", str(fail_stub))
    assert (
        main(
            [
                "verify-cosign",
                "--manifest",
                str(LIVE_MANIFEST),
                "--group",
                "qa-11x",
                "--pub",
                str(ext_pub),
                "--json",
            ]
        )
        == 1
    )
    assert json.loads(capsys.readouterr().out)["failed"] > 0

    unpinned = FleetManifest(
        schema_version="1.0",
        skip_paths=(),
        images=(
            ImageSpec(
                id="bad-unpinned",
                repo="sinfallas/demo",
                tag="latest",
                digest="sha256:short",
                required_platforms=("linux/amd64",),
                require_non_root=True,
                trivy_gate=TrivyGate(),
            ),
        ),
    )
    with pytest.raises(ManifestError, match="QA-COSIGN-UNPINNED"):
        verify_oci_images_cosign(unpinned, ext_pub)
