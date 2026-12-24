#!/usr/bin/env python3
"""Optional sidecar helper that feeds a local read-only spool directory.

This script lives intentionally outside ``diodeguard/`` so the core detection
engine never spawns subprocesses, touches network drivers, or requests capture
privileges. It auto-discovers Wireshark's ``dumpcap``/``tshark`` across ``PATH``
and common install locations (including ``D:\\Wireshark`` on Windows) and writes
passive ``.pcapng`` drops into a local spool directory for DiodeGuard to read.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys


COMMON_WIRESHARK_DIRS = (
    r"C:\Program Files\Wireshark",
    r"C:\Program Files (x86)\Wireshark",
    r"D:\Wireshark",
    r"D:\Program Files\Wireshark",
    r"E:\Wireshark",
    r"E:\Program Files\Wireshark",
    "/usr/bin",
    "/usr/sbin",
    "/usr/local/bin",
    "/opt/homebrew/bin",
)

COMMON_SURICATA_DIRS = (
    r"C:\Program Files\Suricata",
    r"C:\Program Files (x86)\Suricata",
    r"D:\Suricata",
    r"D:\Program Files\Suricata",
    "/usr/bin",
    "/usr/local/bin",
)


def find_suricata(
    *,
    env: dict[str, str] | None = None,
    search_dirs: tuple[str, ...] = COMMON_SURICATA_DIRS,
) -> Path | None:
    """Locate ``suricata`` on PATH or standard install directories."""
    env_map = env if env is not None else os.environ
    exe_names = ("suricata.exe", "suricata") if os.name == "nt" else ("suricata", "suricata.exe")
    for name in exe_names:
        found = shutil.which(name, path=env_map.get("PATH"))
        if found:
            return Path(found)
    for raw_dir in search_dirs:
        for name in exe_names:
            path = Path(raw_dir) / name
            if path.is_file():
                return path
    return None


def find_capture_binary(
    tool: str = "dumpcap",
    *,
    explicit_path: str | Path | None = None,
    env: dict[str, str] | None = None,
    search_dirs: tuple[str, ...] = COMMON_WIRESHARK_DIRS,
) -> Path | None:
    """Locate ``dumpcap`` or ``tshark`` without requiring manual path edits."""
    if explicit_path:
        candidate = Path(explicit_path)
        return candidate if candidate.is_file() else None

    env_map = env if env is not None else os.environ
    exe_names = (f"{tool}.exe", tool) if os.name == "nt" else (tool, f"{tool}.exe")

    for name in exe_names:
        found = shutil.which(name, path=env_map.get("PATH"))
        if found:
            return Path(found)

    candidates: list[Path] = []
    ws_env = env_map.get("WIRESHARK_DIR")
    if ws_env:
        candidates.append(Path(ws_env))
    for raw_dir in search_dirs:
        candidates.append(Path(raw_dir))

    for directory in candidates:
        for name in exe_names:
            path = directory / name
            if path.is_file():
                return path
    return None


def list_interfaces(binary: Path) -> str:
    """Return raw interface listing from ``dumpcap -D`` / ``tshark -D``."""
    proc = subprocess.run(
        [str(binary), "-D"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout).strip()
        raise RuntimeError(f"{binary.name} -D failed (exit {proc.returncode}): {detail}")
    return proc.stdout


def build_capture_command(
    binary: Path,
    *,
    interface: str,
    output_path: Path,
    duration: int | None = None,
    rotate_seconds: int | None = None,
    packet_count: int | None = None,
    ring_files: int | None = None,
    capture_filter: str | None = None,
) -> list[str]:
    """Build a passive capture command for ``dumpcap`` or ``tshark``."""
    cmd = [str(binary), "-i", str(interface), "-w", str(output_path)]
    if duration is not None and duration > 0:
        cmd.extend(["-a", f"duration:{duration}"])
    if rotate_seconds is not None and rotate_seconds > 0:
        cmd.extend(["-b", f"duration:{rotate_seconds}"])
    if ring_files is not None and ring_files > 0:
        cmd.extend(["-b", f"files:{ring_files}"])
    if packet_count is not None and packet_count > 0:
        cmd.extend(["-c", str(packet_count)])
    if capture_filter:
        cmd.extend(["-f", capture_filter])
    return cmd


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(
        description="Auto-discover Wireshark dumpcap/tshark and write passive .pcapng drops to a DiodeGuard spool."
    )
    parser.add_argument("--tool", choices=("dumpcap", "tshark"), default="dumpcap")
    parser.add_argument("--dumpcap-path", help="Optional explicit path to dumpcap/tshark executable")
    parser.add_argument("--list-interfaces", action="store_true", help="List available capture interfaces and exit")
    parser.add_argument("--interface", help="Interface index or name from --list-interfaces")
    parser.add_argument("--spool-dir", default="var/spool", help="Local read-only spool directory for .pcapng drops")
    parser.add_argument("--output-name", default="live.pcapng", help="Base filename inside --spool-dir")
    parser.add_argument("--duration", type=int, help="Stop capture after N seconds")
    parser.add_argument("--rotate-seconds", type=int, help="Rotate to a new .pcapng file every N seconds")
    parser.add_argument("--ring-files", type=int, help="Keep only the newest N rotated files")
    parser.add_argument("--packet-count", type=int, help="Stop after capturing N packets")
    parser.add_argument("--capture-filter", help="Optional BPF capture filter")
    parser.add_argument("--dry-run", action="store_true", help="Print the resolved command without running it")
    args = parser.parse_args(argv)

    binary = find_capture_binary(args.tool, explicit_path=args.dumpcap_path)
    if binary is None:
        other = "tshark" if args.tool == "dumpcap" else "dumpcap"
        binary = find_capture_binary(other)
    if binary is None:
        print(
            "Could not find dumpcap or tshark on PATH, WIRESHARK_DIR, or common install locations. "
            "Pass --dumpcap-path or set WIRESHARK_DIR.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    if args.list_interfaces:
        print(f"Using capture tool: {binary}")
        print(list_interfaces(binary), end="")
        return

    if not args.interface:
        print("Error: --interface is required unless --list-interfaces is set.", file=sys.stderr)
        raise SystemExit(2)

    spool_dir = Path(args.spool_dir)
    if not args.dry_run:
        spool_dir.mkdir(parents=True, exist_ok=True)
    output_path = spool_dir / args.output_name
    cmd = build_capture_command(
        binary,
        interface=args.interface,
        output_path=output_path,
        duration=args.duration,
        rotate_seconds=args.rotate_seconds,
        packet_count=args.packet_count,
        ring_files=args.ring_files,
        capture_filter=args.capture_filter,
    )
    if args.dry_run:
        print(" ".join(cmd))
        return

    print(f"Passive capture sidecar -> {output_path}")
    print(f"Command: {' '.join(cmd)}")
    proc = subprocess.run(cmd, check=False)
    raise SystemExit(proc.returncode)


if __name__ == "__main__":
    main()
