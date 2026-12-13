# SPDX-License-Identifier: MIT
# Copyright (C) 2026 Jesus Palencia <sinfallas@gmail.com> (Creado en Tecno Consultores)

"""Module entrypoint enabling `python3 -m fleet_sync`."""

from __future__ import annotations

from fleet_sync.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
