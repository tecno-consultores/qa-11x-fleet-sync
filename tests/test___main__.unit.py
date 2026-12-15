# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Unit tests for fleet_sync.__main__ (`python3 -m fleet_sync`, REQ-006)."""

from __future__ import annotations

import importlib
import os
import runpy
import subprocess
import sys
from pathlib import Path

import pytest


def test_req_006_main_module_import_and_runpy_version(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-006: importing fleet_sync.__main__ does not exit; runpy executes CLI."""
    mod = importlib.import_module("fleet_sync.__main__")
    assert hasattr(mod, "main")

    monkeypatch.setattr(sys, "argv", ["fleet_sync", "--version"])
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("fleet_sync", run_name="__main__")
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "qa-11x-fleet-sync" in out
    assert "1.0.0" in out


def test_req_006_main_module_runpy_propagates_error_exit(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """REQ-006: python3 -m fleet_sync propagates non-zero exit code on errors."""
    monkeypatch.setattr(
        sys, "argv", ["fleet_sync", "check", "--manifest", "/nonexistent/fleet-manifest.json"]
    )
    with pytest.raises(SystemExit) as exc:
        runpy.run_module("fleet_sync", run_name="__main__")
    assert exc.value.code == 1
    assert "ERROR:" in capsys.readouterr().err


def test_req_006_python_dash_m_subprocess() -> None:
    """REQ-006: subprocess `python3 -m fleet_sync --version` succeeds offline."""
    src_dir = str(Path(__file__).resolve().parent.parent / "src")
    env = {**os.environ, "PYTHONPATH": src_dir}
    proc = subprocess.run(
        [sys.executable, "-m", "fleet_sync", "--version"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert proc.returncode == 0
    assert "qa-11x-fleet-sync 1.0.0" in proc.stdout
