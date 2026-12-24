#!/usr/bin/env python3
"""One-command DiodeGuard SOC launcher (outside ``diodeguard/`` core).

Features for clean-PC reliability:
  - Auto-bootstraps Python (via winget on Windows) if missing
  - Auto-creates ``.venv`` and installs slim ``requirements-soc.txt`` if
    ``fastapi`` / ``uvicorn`` / ``pydantic`` are missing
  - Starts optional sidecars (``capture_spool``, ``worker``, ``health_server``)
    and keeps the dashboard alive even if an optional sidecar exits (e.g.
    Wireshark/Npcap not installed on a fresh machine)
  - Waits until ``/api/health``, ``/``, and ``/api/overview`` all respond
    ``200 OK`` (plus a short settle pause) before opening the browser so the
    UI never opens before it finishes loading
  - Logs diagnostics to ``var/logs/launcher.log`` and pauses on fatal errors
    when run as a frozen executable so the window never disappears silently.

Press Ctrl+C to shut down all child processes cleanly.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import time
import urllib.request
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


def _refresh_windows_path() -> None:
    """Reload Machine + User PATH from the Windows registry in-process."""
    if os.name != "nt":
        return
    try:
        import winreg

        parts: list[str] = []
        for hive, subkey in (
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            (winreg.HKEY_CURRENT_USER, r"Environment"),
        ):
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    val, _ = winreg.QueryValueEx(key, "Path")
                    if val:
                        parts.append(str(val))
            except OSError:
                pass
        if parts:
            os.environ["PATH"] = ";".join(parts)
    except Exception:
        pass


def _python_works(exe: str) -> bool:
    try:
        proc = subprocess.run(
            [exe, "-c", "import sys; print(sys.version_info[:2])"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def resolve_python_executable(root: Path, *, allow_install: bool = False) -> str:
    """Return a real working Python interpreter path (never frozen DiodeGuard.exe)."""
    if not getattr(sys, "frozen", False):
        return sys.executable
    for candidate in (
        root / ".venv" / "Scripts" / "python.exe",
        root / ".venv" / "bin" / "python",
    ):
        if candidate.is_file() and _python_works(str(candidate)):
            return str(candidate)
    for name in ("python", "python3", "py"):
        found = shutil.which(name)
        if found and _python_works(found):
            return found
    if allow_install and os.name == "nt" and shutil.which("winget"):
        print("Python 3.10+ not found. Installing Python 3.12 via winget...")
        subprocess.run(
            [
                "winget", "install", "--id", "Python.Python.3.12", "-e",
                "--accept-source-agreements", "--accept-package-agreements",
            ],
            check=False,
        )
        _refresh_windows_path()
        for name in ("python", "python3", "py"):
            found = shutil.which(name)
            if found and _python_works(found):
                return found
    raise RuntimeError(
        "Python 3.10+ not found on PATH.\n"
        "Install Python from https://www.python.org/downloads/ (check 'Add Python to PATH')\n"
        "or double-click setup_and_run.bat."
    )


def ensure_soc_dependencies(py: str, root: Path, *, log_fn=None) -> str:
    """Ensure fastapi, uvicorn, pydantic, and multipart are importable.

    If missing, creates ``.venv`` (when running outside one) and installs the
    slim ``requirements-soc.txt`` (~15 MB) so a fresh PC works out of the box.
    """
    check_cmd = [py, "-c", "import fastapi, uvicorn, pydantic, multipart"]
    proc = subprocess.run(check_cmd, capture_output=True, text=True, timeout=10, check=False)
    if proc.returncode == 0:
        return py

    msg = "First-run setup: installing DiodeGuard SOC runtime packages (fastapi, uvicorn, pydantic)..."
    print(msg)
    if log_fn:
        log_fn(msg)

    venv_py = root / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    if not venv_py.is_file():
        print("Creating local virtual environment (.venv)...")
        mk = subprocess.run([py, "-m", "venv", str(root / ".venv")], cwd=str(root), check=False)
        if mk.returncode != 0:
            raise RuntimeError("Failed to create .venv. Check disk space and Python installation.")
    target_py = str(venv_py) if venv_py.is_file() else py

    req = root / "requirements-soc.txt"
    if not req.is_file():
        req = root / "requirements.txt"
    if req.is_file():
        subprocess.run([target_py, "-m", "pip", "install", "--upgrade", "pip", "-q"], check=False)
        inst = subprocess.run([target_py, "-m", "pip", "install", "-r", str(req)], cwd=str(root), check=False)
    else:
        inst = subprocess.run(
            [target_py, "-m", "pip", "install", "fastapi>=0.115,<1", "uvicorn>=0.30,<1", "pydantic>=2,<3", "python-multipart>=0.0.9,<1"],
            cwd=str(root), check=False,
        )
    if inst.returncode != 0:
        raise RuntimeError(
            "Failed to install Python dependencies. Check internet connection or run setup_and_run.bat."
        )
    verify = subprocess.run([target_py, "-c", "import fastapi, uvicorn, pydantic"], capture_output=True, timeout=10, check=False)
    if verify.returncode != 0:
        raise RuntimeError("Dependencies installed, but importing fastapi/uvicorn failed.")
    print("First-run dependency setup complete.\n")
    if log_fn:
        log_fn(f"Installed SOC deps into {target_py}")
    return target_py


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
    for rel in ("var/spool", "var/state", "var/reports", "var/exports", "var/logs", "var/corpus", "var/uploads"):
        (ROOT / rel).mkdir(parents=True, exist_ok=True)
    cfg = ROOT / "var" / "runtime_config.json"
    if not cfg.exists():
        example = ROOT / "docs" / "runtime_config.example.json"
        if example.exists():
            cfg.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
    allowlist = ROOT / "var" / "state" / "allowlist.json"
    if not allowlist.exists():
        allowlist.write_text('{"cidrs":[],"domains":[],"ports":[],"ja4s":[],"threat_classes":[]}\n', encoding="utf-8")
    return cfg


def ensure_health_token() -> Path:
    token_path = ROOT / "var" / "state" / "health.token"
    if not token_path.exists():
        token_path.write_text(secrets.token_urlsafe(24) + "\n", encoding="utf-8")
    return token_path


def _pause_if_frozen(is_frozen: bool) -> None:
    if is_frozen and sys.stdin and sys.stdin.isatty():
        try:
            input("\nPress Enter to close...")
        except EOFError:
            pass


def _wait_until_dashboard_ready(port: int, ui: str, timeout_s: float = 45.0) -> bool:
    """Wait until backend API, HTML page, and overview JSON are all ready."""
    urls = (
        [
            f"http://127.0.0.1:{port}/api/health",
            f"http://127.0.0.1:{port}/",
            f"http://127.0.0.1:{port}/api/overview",
        ]
        if ui == "react"
        else [f"http://127.0.0.1:{port}/"]
    )
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        all_ok = True
        for url in urls:
            try:
                with urllib.request.urlopen(url, timeout=2.0) as resp:
                    if not (200 <= resp.status < 400):
                        all_ok = False
                        break
                    # Read body to ensure server finished sending payload
                    resp.read(2048)
            except Exception:
                all_ok = False
                break
        if all_ok:
            # Give initial live capture / React hydration a short settle window
            time.sleep(1.5)
            return True
        time.sleep(0.5)
    return False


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
    parser.add_argument("--no-bootstrap", action="store_true", help="Skip automatic dependency installation check")
    parser.add_argument("--dry-run", action="store_true", help="Print child commands without starting them")
    args = parser.parse_args(argv)

    is_frozen = bool(getattr(sys, "frozen", False))
    if is_frozen and not args.live_interface and not args.auto_interface:
        args.auto_interface = True
    if is_frozen and not args.open_browser and not args.dry_run:
        args.open_browser = True

    if not (ROOT / "dashboard" / "app.py").is_file():
        print(
            f"DiodeGuard project files not found near: {ROOT}\n"
            "Extract the full DiodeGuard zip and run DiodeGuard.exe from inside that folder.",
            file=sys.stderr,
        )
        _pause_if_frozen(is_frozen)
        raise SystemExit(2)

    if args.dry_run:
        cfg = ROOT / "var" / "runtime_config.json"
        token_path = ROOT / "var" / "state" / "health.token"
    else:
        cfg = ensure_runtime_dirs()
        token_path = ensure_health_token()

    log_path = ROOT / "var" / "logs" / "launcher.log"

    def log(msg: str) -> None:
        if args.dry_run:
            return
        try:
            with log_path.open("a", encoding="utf-8") as lf:
                lf.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")
        except Exception:
            pass

    try:
        py = resolve_python_executable(ROOT, allow_install=(not args.dry_run and not args.no_bootstrap and is_frozen))
        if not args.dry_run and not args.no_bootstrap and args.ui == "react":
            py = ensure_soc_dependencies(py, ROOT, log_fn=log)
    except RuntimeError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        log(f"FATAL: {exc}")
        _pause_if_frozen(is_frozen)
        raise SystemExit(2)

    log(f"frozen={is_frozen} root={ROOT} py={py} auto_iface={args.auto_interface} open_browser={args.open_browser}")

    chosen_iface = args.live_interface
    if not chosen_iface and args.auto_interface:
        chosen_iface = detect_default_interface()
        if chosen_iface:
            print(f"Auto-detected capture interface: #{chosen_iface}")
        else:
            print("Note: Wireshark/dumpcap not detected or no active Wi-Fi/Ethernet adapter.")
            print("Running in Demo / PCAP / Spool-watch mode (install Wireshark + Npcap later for live Wi-Fi capture).")

    commands: list[tuple[str, list[str], bool]] = []  # (name, cmd, required)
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
            False,
        ))
    if not args.no_worker:
        commands.append((
            "worker",
            [py, str(ROOT / "scripts" / "run_worker.py"), "--config", str(cfg), "--forever"],
            False,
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
            False,
        ))
    if args.ui == "react" and (ROOT / "api" / "server.py").is_file() and (ROOT / "web" / "dist" / "index.html").is_file():
        commands.append((
            "dashboard",
            [py, str(ROOT / "api" / "server.py"), "--host", "127.0.0.1", "--port", str(args.port)],
            True,
        ))
    else:
        commands.append((
            "dashboard",
            [
                py, "-m", "streamlit", "run", str(ROOT / "dashboard" / "app.py"),
                "--server.port", str(args.port),
                "--server.headless", "true",
            ],
            True,
        ))

    if args.dry_run:
        for name, cmd, _req in commands:
            print(f"[{name}] {' '.join(cmd)}")
        return

    procs: list[tuple[str, subprocess.Popen[bytes], bool]] = []
    warned_exited: set[str] = set()

    def shutdown(*_ignored: object) -> None:
        print("\nShutting down DiodeGuard SOC stack...")
        for name, proc, _req in reversed(procs):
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

    for name, cmd, req in commands:
        print(f"Starting {name}: {' '.join(cmd)}")
        log(f"start {name}: {' '.join(cmd)}")
        procs.append((name, subprocess.Popen(cmd, cwd=str(ROOT)), req))

    print(f"\nWaiting for DiodeGuard SOC to finish loading on http://127.0.0.1:{args.port} ...")
    print(f"Loopback health endpoint -> http://127.0.0.1:{args.health_port}/health (token: {token_path})")
    print("Press Ctrl+C to stop cleanly.")

    if args.open_browser:
        ready = _wait_until_dashboard_ready(args.port, args.ui, timeout_s=45.0)
        if ready:
            print(f"DiodeGuard SOC is ready -> opening http://127.0.0.1:{args.port}")
            log(f"ready -> opening browser http://127.0.0.1:{args.port}")
            try:
                webbrowser.open(f"http://127.0.0.1:{args.port}")
            except Exception:
                pass
        else:
            print(f"Note: server is still warming up — open http://127.0.0.1:{args.port} manually in a few seconds.")
            log("timeout waiting for dashboard readiness")

    while True:
        time.sleep(1.0)
        for name, proc, req in procs:
            code = proc.poll()
            if code is None:
                continue
            if req:
                print(f"Required process {name} exited with code {code}; shutting down stack.")
                log(f"FATAL: required {name} exited with code {code}")
                shutdown()
            elif name not in warned_exited:
                warned_exited.add(name)
                print(f"Warning: optional sidecar '{name}' exited with code {code}. Dashboard remains running.")
                log(f"WARN: optional {name} exited with code {code}")


if __name__ == "__main__":
    main()
