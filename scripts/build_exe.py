#!/usr/bin/env python3
"""Optional PyInstaller packager that builds ``dist/DiodeGuard.exe``.

Requires ``pip install pyinstaller`` first. The compiled executable is a thin
plug-and-play launcher that runs ``scripts/start_soc.py --auto-interface
--open-browser`` (keeping all passive/read-only safety guarantees intact).
"""

from __future__ import annotations

import importlib.util
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def main() -> None:
    if importlib.util.find_spec("PyInstaller") is None:
        print(
            "PyInstaller is not installed in this environment.\n"
            "Install it first with:\n"
            "  pip install pyinstaller\n"
            "Then re-run:\n"
            "  python scripts/build_exe.py",
            file=sys.stderr,
        )
        raise SystemExit(2)

    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--onefile",
        "--name", "DiodeGuard",
        "--distpath", str(ROOT / "dist"),
        "--workpath", str(ROOT / "build"),
        "--specpath", str(ROOT / "build"),
        str(ROOT / "scripts" / "start_soc.py"),
    ]
    print("Building standalone launcher:", " ".join(cmd))
    proc = subprocess.run(cmd, cwd=str(ROOT), check=False)
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)
    print(f"\nBuilt: {ROOT / 'dist' / 'DiodeGuard.exe'}")
    print("Place DiodeGuard.exe next to the repo folder (or bundle var/ and dashboard/) and double-click to launch.")


if __name__ == "__main__":
    main()
