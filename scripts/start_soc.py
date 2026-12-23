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
import shutil
import signal
import subprocess
import sys
import time
import webbrowser


def resolve_project_root() -> Path:
    """Resolve the DiodeGuard repo root whether run as Python or frozen .exe."""
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for candidate in (exe_dir, exe_dir.parent):
            if (candidate / "dashboard" / "app.py").is_file() and (candidate / "scripts" / "run_worker.py").is_file():
                return candidate
        return exe_dir
    return Path(__file__).resolve().parents[1]


def resolve_python_executable(root: Path) -> str:
    """Return a real Python interpreter path (never the frozen DiodeGuard.exe)."""
    if not getattr(sys, "frozen", False):
        return sys.executable
    for candidate in (
        root / ".venv" / "Scripts" / "python.exe",
        root / ".venv" / "bin" / "python",
    ):
        if candidate.is_file():
            return str(candidate)
    for name in ("python", "python3", "py"):
        found = shutil.which(name)
        if found:
            return found
    raise RuntimeError(
        "Python 3.10+ not found. Run .\\install.ps1 first or install Python on PATH."
    )


ROOT = resolve_project_root()


def detect_default_interface() -> str:
    """Auto-select the currently UP Wi-Fi/Ethernet/RNDIS dumpcap interface."""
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
    up_names: list[str] = []
    try:
        up_proc = subprocess.run(
            [
                "powershell", "-NoProfile", "-Command",
                "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' } | Select-Object -ExpandProperty Name",
            ],
            capture_output=True, text=True, timeout=4, check=False,
        )
        up_names = [ln.strip().lower() for ln in up_proc.stdout.splitlines() if ln.strip()]
    except Exception:
        pass

    entries: list[tuple[str, str, str]] = []
    for line in listing.splitlines():
        line = line.strip()
        if not line or not line[0].isdigit() or "." not in line:
            continue
        idx, rest = line.split(".", 1)
        idx = idx.strip()
        low = rest.lower()
        if "loopback" in low or "local area connection*" in low:
            continue
        friendly = rest.rsplit("(", 1)[1][:-1].strip().lower() if "(" in rest and rest.endswith(")") else low
        entries.append((idx, friendly, low))

    for up in up_names:
        for idx, friendly, _low in entries:
            if friendly == up:
                return idx
    for up in up_names:
        for idx, _friendly, low in entries:
            if up in low:
                return idx
    for idx, _friendly, low in entries:
        if "wi-fi" in low or "ethernet" in low:
            return idx
    return entries[0][0] if entries else ""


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
    parser.add_argument("--port", type=int, default=8000, help="SOC dashboard port (default 8000 for React/FastAPI, 8501 for Streamlit)")
    parser.add_argument("--ui", default="react", choices=("react", "streamlit"), help="UI backend: react (default FastAPI+React) or streamlit (fallback)")
    parser.add_argument("--health-port", type=int, default=8787, help="Loopback health server port")
    parser.add_argument("--no-worker", action="store_true", help="Skip background SpoolCollector worker")
    parser.add_argument("--no-health", action="store_true", help="Skip loopback health server")
    parser.add_argument("--dry-run", action="store_true", help="Print child commands without starting them")
    args = parser.parse_args(argv)

    is_frozen = bool(getattr(sys, "frozen", False))
    if is_frozen and not args.live_interface and not args.auto_interface:
        args.auto_interface = True
    if is_frozen and not args.open_browser and not args.dry_run:
        args.open_browser = True

    if not (ROOT / "dashboard" / "app.py").is_file():
        msg = (
            f"DiodeGuard project files not found near: {ROOT}\n"
            "Place DiodeGuard.exe inside the extracted DiodeGuard folder (next to dashboard\\ and scripts\\)."
        )
        print(msg, file=sys.stderr)
        if is_frozen and sys.stdin and sys.stdin.isatty():
            input("Press Enter to close...")
        raise SystemExit(2)

    if args.dry_run:
        cfg = ROOT / "var" / "runtime_config.json"
        token_path = ROOT / "var" / "state" / "health.token"
    else:
        cfg = ensure_runtime_dirs()
        token_path = ensure_health_token()
    try:
        py = resolve_python_executable(ROOT)
    except RuntimeError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        if is_frozen and sys.stdin and sys.stdin.isatty():
            input("Press Enter to close...")
        raise SystemExit(2)

    if not args.dry_run:
        log_path = ROOT / "var" / "logs" / "launcher.log"
        with log_path.open("a", encoding="utf-8") as lf:
            lf.write(
                f"\n[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] "
                f"frozen={is_frozen} root={ROOT} py={py} auto_iface={args.auto_interface} open_browser={args.open_browser}\n"
            )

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
    if args.ui == "react" and (ROOT / "api" / "server.py").is_file() and (ROOT / "web" / "dist" / "index.html").is_file():
        commands.append((
            "dashboard",
            [py, str(ROOT / "api" / "server.py"), "--host", "127.0.0.1", "--port", str(args.port)],
        ))
    else:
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

    print(f"\nDiodeGuard SOC running -> http://127.0.0.1:{args.port}")
    print(f"Loopback health endpoint -> http://127.0.0.1:{args.health_port}/health (token: {token_path})")
    print("Press Ctrl+C to stop cleanly.")
    if args.open_browser:
        import urllib.request

        health_url = f"http://127.0.0.1:{args.port}/api/health" if args.ui == "react" else f"http://127.0.0.1:{args.port}/"
        ready = False
        deadline = time.monotonic() + 30.0
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(health_url, timeout=1.5) as resp:
                    if 200 <= resp.status < 500:
                        ready = True
                        break
            except Exception:
                pass
            time.sleep(0.35)
        if ready:
            try:
                webbrowser.open(f"http://127.0.0.1:{args.port}")
            except Exception:
                pass
        else:
            print(f"Note: server still starting — open http://127.0.0.1:{args.port} manually.")
    while True:
        time.sleep(1.0)
        for name, proc in procs:
            code = proc.poll()
            if code is not None:
                print(f"Process {name} exited with code {code}; shutting down stack.")
                shutdown()


if __name__ == "__main__":
    main()
