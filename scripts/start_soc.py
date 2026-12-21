#!/usr/bin/env python3
"""One-command DiodeGuard SOC launcher (outside ``diodeguard/`` core).

Coordinates optional separate OS processes:
  1. ``scripts/capture_spool.py`` (only if ``--live-interface`` is given)
  2. ``scripts/run_worker.py``    (continuous read-only spool worker)
  3. ``scripts/health_server.py`` (loopback-only GET/HEAD health endpoint)
  4. Streamlit SOC dashboard      (``dashboard/app.py``)

Press Ctrl+C to shut down all child processes cleanly.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import time
import webbrowser

ROOT = Path(__file__).resolve().parents[1]


def detect_default_interface() -> str:
    """Best-effort auto-selection of the primary Wi-Fi/Ethernet dumpcap interface."""
    try:
        import importlib.util

        cs_path = ROOT / "scripts" / "capture_spool.py"
        spec = importlib.util.spec_from_file_location("capture_spool", cs_path)
        if not spec or not spec.loader:
            return ""
        cs = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(cs)
        binary = cs.find_capture_binary("dumpcap")
        if not binary:
            return ""
        listing = cs.list_interfaces(binary)
    except Exception:
        return ""
    fallback = ""
    for line in listing.splitlines():
        line = line.strip()
        if not line or not line[0].isdigit() or "." not in line:
            continue
        idx = line.split(".", 1)[0].strip()
        low = line.lower()
        if "loopback" in low or "local area connection*" in low:
            continue
        if "wi-fi" in low or "ethernet" in low:
            return idx
        if not fallback:
            fallback = idx
    return fallback


def ensure_runtime_dirs() -> Path:
    for rel in ("var/spool", "var/state", "var/reports", "var/exports", "var/logs"):
        (ROOT / rel).mkdir(parents=True, exist_ok=True)
    cfg = ROOT / "var" / "runtime_config.json"
    if not cfg.exists():
        example = ROOT / "docs" / "runtime_config.example.json"
        if example.exists():
            cfg.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
    return cfg


def ensure_health_token() -> Path:
    token_path = ROOT / "var" / "state" / "health.token"
    if not token_path.exists():
        token_path.write_text(secrets.token_urlsafe(24) + "\n", encoding="utf-8")
    return token_path


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Start the DiodeGuard passive SOC stack.")
    parser.add_argument("--live-interface", default="", help="Optional dumpcap interface id/name for live drops")
    parser.add_argument("--auto-interface", action="store_true", help="Auto-detect primary Wi-Fi/Ethernet dumpcap interface")
    parser.add_argument("--open-browser", action="store_true", help="Open the SOC dashboard in the default browser")
    parser.add_argument("--rotate-seconds", type=int, default=10, help="pcapng rotation period in seconds")
    parser.add_argument("--ring-files", type=int, default=6, help="Number of rotated spool files to retain")
    parser.add_argument("--port", type=int, default=8501, help="Streamlit dashboard port")
    parser.add_argument("--health-port", type=int, default=8787, help="Loopback health server port")
    parser.add_argument("--no-worker", action="store_true", help="Skip background SpoolCollector worker")
    parser.add_argument("--no-health", action="store_true", help="Skip loopback health server")
    parser.add_argument("--dry-run", action="store_true", help="Print child commands without starting them")
    args = parser.parse_args(argv)

    cfg = ensure_runtime_dirs()
    token_path = ensure_health_token()
    py = sys.executable

    chosen_iface = args.live_interface
    if not chosen_iface and args.auto_interface:
        chosen_iface = detect_default_interface()
        if chosen_iface:
            print(f"Auto-detected capture interface: #{chosen_iface}")
        else:
            print("No live Wi-Fi/Ethernet interface auto-detected; running in spool-watch mode.")

    commands: list[tuple[str, list[str]]] = []
    if chosen_iface:
        commands.append((
            "capture_spool",
            [
                py, str(ROOT / "scripts" / "capture_spool.py"),
                "--interface", chosen_iface,
                "--spool-dir", str(ROOT / "var" / "spool"),
                "--rotate-seconds", str(args.rotate_seconds),
                "--ring-files", str(args.ring_files),
            ],
        ))
    if not args.no_worker:
        commands.append((
            "worker",
            [py, str(ROOT / "scripts" / "run_worker.py"), "--config", str(cfg), "--forever"],
        ))
    if not args.no_health:
        commands.append((
            "health_server",
            [
                py, str(ROOT / "scripts" / "health_server.py"),
                "--state", str(ROOT / "var" / "state" / "health.json"),
                "--port", str(args.health_port),
                "--token-file", str(token_path),
            ],
        ))
    commands.append((
        "dashboard",
        [
            py, "-m", "streamlit", "run", str(ROOT / "dashboard" / "app.py"),
            "--server.port", str(args.port),
            "--server.headless", "true",
        ],
    ))

    if args.dry_run:
        for name, cmd in commands:
            print(f"[{name}] {' '.join(cmd)}")
        return

    procs: list[tuple[str, subprocess.Popen[bytes]]] = []

    def shutdown(*_ignored: object) -> None:
        print("\nShutting down DiodeGuard SOC stack...")
        for name, proc in reversed(procs):
            if proc.poll() is None:
                try:
                    proc.terminate()
                    proc.wait(timeout=5)
                except Exception:
                    proc.kill()
                print(f"  stopped {name}")
        raise SystemExit(0)

    signal.signal(signal.SIGINT, shutdown)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, shutdown)

    for name, cmd in commands:
        print(f"Starting {name}: {' '.join(cmd)}")
        procs.append((name, subprocess.Popen(cmd, cwd=str(ROOT))))

    print(f"\nDiodeGuard SOC running -> http://localhost:{args.port}")
    print(f"Loopback health endpoint -> http://127.0.0.1:{args.health_port}/health (token: {token_path})")
    print("Press Ctrl+C to stop cleanly.")
    if args.open_browser:
        time.sleep(2.5)
        try:
            webbrowser.open(f"http://localhost:{args.port}")
        except Exception:
            pass
    while True:
        time.sleep(1.0)
        for name, proc in procs:
            code = proc.poll()
            if code is not None:
                print(f"Process {name} exited with code {code}; shutting down stack.")
                shutdown()


if __name__ == "__main__":
    main()
