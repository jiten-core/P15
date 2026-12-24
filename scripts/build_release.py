#!/usr/bin/env python3
"""Package a clean, ready-to-run Windows release archive for DiodeGuard.

Creates ``dist/DiodeGuard-<version>-windows.zip`` containing ``DiodeGuard.exe``,
``install.ps1``, ``start_all.bat``, ``stop_all.bat``, ``start_soc.ps1``,
``diodeguard/``, ``api/``, ``web/dist/``, ``dashboard/``, ``scripts/``,
``data/``, ``docs/``, ``models_bundle/``, ``var/intel/ja3_blocklist.json``,
``var/datasets/tranco_ngram.json``, ``var/corpus/heavy_labeled.pcap``,
``var/corpus/heavy_suricata_eve.json``, ``var/reports/*.json``,
``requirements.txt``, and ``README.md``.
"""

from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import zipfile

ROOT = Path(__file__).resolve().parents[1]

INCLUDE_FILES = [
    "README.md",
    "requirements.txt",
    "requirements-soc.txt",
    "install.ps1",
    "install.sh",
    "setup_and_run.bat",
    "start_soc.ps1",
    "start_all.bat",
    "stop_all.bat",
    "var/intel/ja3_blocklist.json",
    "var/datasets/tranco_ngram.json",
    "var/corpus/heavy_labeled.pcap",
    "var/corpus/heavy_suricata_eve.json",
]

INCLUDE_DIRS = [
    "diodeguard",
    "api",
    "web/dist",
    "dashboard",
    "scripts",
    "companion",
    "models_bundle",
    "data",
    "docs",
    "lab",
    "var/reports",
]

SKIP_PARTS = {"__pycache__", ".pytest_cache", ".venv", ".git"}
SKIP_SUFFIXES = {".pyc", ".pyo", ".jsonl"}


def build_zip(version: str = "v2.6.0") -> tuple[Path, str]:
    dist_dir = ROOT / "dist"
    dist_dir.mkdir(parents=True, exist_ok=True)
    zip_path = dist_dir / f"DiodeGuard-{version}-windows.zip"

    seen: set[str] = set()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for name in INCLUDE_FILES:
            src = ROOT / name
            if src.is_file() and name not in seen:
                zf.write(src, name)
                seen.add(name)

        exe_src = dist_dir / "DiodeGuard.exe"
        if exe_src.is_file() and "DiodeGuard.exe" not in seen:
            zf.write(exe_src, "DiodeGuard.exe")
            seen.add("DiodeGuard.exe")

        for dname in INCLUDE_DIRS:
            base = ROOT / dname
            if not base.is_dir():
                continue
            for item in sorted(base.rglob("*")):
                if not item.is_file():
                    continue
                if any(part in SKIP_PARTS for part in item.parts):
                    continue
                if item.suffix in SKIP_SUFFIXES and not item.as_posix().endswith("/data/demo_flows.jsonl"):
                    # Keep demo_flows.jsonl under data/, skip bulky runtime .jsonl logs in var/reports/
                    if not item.relative_to(ROOT).as_posix().startswith("data/"):
                        continue
                rel = item.relative_to(ROOT).as_posix()
                if rel in seen:
                    continue
                zf.write(item, rel)
                seen.add(rel)

    sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
    return zip_path, sha


def main() -> None:
    parser = argparse.ArgumentParser(description="Build DiodeGuard release zip archive.")
    parser.add_argument("--version", default="v2.6.0")
    args = parser.parse_args()
    zip_path, sha = build_zip(args.version)
    print(f"Built {zip_path} ({zip_path.stat().st_size:,} bytes) sha256={sha}")


if __name__ == "__main__":
    main()
