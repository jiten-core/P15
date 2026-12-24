#!/usr/bin/env python3
"""One-command DiodeGuard SOC launcher & first-run setup wizard (outside ``diodeguard/``).

On first run (when ``var/state/.setup_done`` does not exist, or with ``--reset-setup``),
this launcher offers a single-key setup wizard covering ALL passive DiodeGuard tools:
  - Python 3.12 (auto-installed via winget if missing)
  - Slim SOC deps (fastapi, uvicorn, pydantic, python-multipart) in ``.venv``
  - Wireshark (dumpcap / tshark + Npcap) via winget, verified with ``dumpcap -D``
  - Suricata (OISF.Suricata 7.0.10) via winget (optional cross-sensor DG+S)
  - Zeek (Linux/WSL2 only — detects WSL2 and offers apt install)
  - Node.js LTS (only if ``web/dist/`` is missing)
  - Optional dev/ML extras (streamlit, plotly, pytest, scikit-learn, numpy, lightgbm)

Nmap is intentionally NEVER installed or bundled (active probing violates P15).

On every subsequent launch, setup is skipped completely and DiodeGuard boots
straight into LIVE NETWORK (when Wireshark+Npcap is ready) + worker + health + SOC,
waiting until ``/api/health``, ``/``, and ``/api/overview`` all return 200 OK
before opening the browser.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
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
    if getattr(sys, "frozen", False):
        exe_dir = Path(sys.executable).resolve().parent
        for candidate in (exe_dir, exe_dir.parent):
            if (candidate / "dashboard" / "app.py").is_file() and (candidate / "scripts" / "run_worker.py").is_file():
                return candidate
        return exe_dir
    return Path(__file__).resolve().parents[1]


ROOT = resolve_project_root()


def _refresh_windows_path() -> None:
    if os.name != "nt":
        return
    try:
        import winreg

        existing = [p for p in os.environ.get("PATH", "").split(";") if p]
        seen = {p.rstrip("\\/").lower() for p in existing}
        candidates: list[str] = []
        for hive, subkey in (
            (winreg.HKEY_LOCAL_MACHINE, r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment"),
            (winreg.HKEY_CURRENT_USER, r"Environment"),
        ):
            try:
                with winreg.OpenKey(hive, subkey) as key:
                    val, _ = winreg.QueryValueEx(key, "Path")
                    if val:
                        candidates.extend(os.path.expandvars(str(val)).split(";"))
            except OSError:
                pass
        local_app = os.environ.get("LOCALAPPDATA")
        if local_app:
            candidates.append(str(Path(local_app) / "Microsoft" / "WindowsApps"))
        for entry in candidates:
            entry = entry.strip()
            norm = entry.rstrip("\\/").lower()
            if entry and norm not in seen:
                existing.append(entry)
                seen.add(norm)
        if existing:
            os.environ["PATH"] = ";".join(existing)
    except Exception:
        pass


def _load_capture_spool():
    cs_path = ROOT / "scripts" / "capture_spool.py"
    if not cs_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("capture_spool", cs_path)
    if not spec or not spec.loader:
        return None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _find_binary_tool(tool: str) -> str | None:
    cs = _load_capture_spool()
    if cs is not None:
        if tool in ("dumpcap", "tshark"):
            p = cs.find_capture_binary(tool)
            return str(p) if p else None
        if tool == "suricata" and hasattr(cs, "find_suricata"):
            p = cs.find_suricata()
            return str(p) if p else None
    found = shutil.which(tool)
    return found


def _verify_dumpcap_live(dumpcap_path: str | None) -> tuple[bool, str]:
    """Verify dumpcap -D succeeds and returns at least one non-empty interface."""
    if not dumpcap_path:
        return False, "not installed"
    try:
        proc = subprocess.run(
            [dumpcap_path, "-D"],
            capture_output=True, text=True, timeout=10, check=False,
        )
        out = (proc.stdout or "") + (proc.stderr or "")
        if proc.returncode != 0:
            return False, f"driver/Npcap check failed (exit {proc.returncode})"
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip() and ln.strip()[0].isdigit()]
        if not lines:
            return False, "no capture interfaces visible (install/enable Npcap)"
        return True, f"{len(lines)} interface(s) ready"
    except Exception as exc:
        return False, str(exc)


def _wsl_has_distro() -> bool:
    """Return True ONLY if WSL2 actually has at least one Linux distro installed.

    Never invokes ``wsl -e ...`` when no distro exists (otherwise Windows pops up
    its interactive 'Press any key to install WSL' prompt!).
    """
    if os.name != "nt" or not shutil.which("wsl"):
        return False
    try:
        proc = subprocess.run(
            ["wsl", "--list", "--quiet"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        if proc.returncode != 0:
            return False
        raw = (proc.stdout or "").replace("\x00", "")
        return any(ln.strip() for ln in raw.splitlines())
    except Exception:
        return False


def _check_zeek_available() -> tuple[bool, str]:
    found = shutil.which("zeek")
    if found:
        return True, found
    if _wsl_has_distro():
        try:
            proc = subprocess.run(
                ["wsl", "-e", "which", "zeek"],
                capture_output=True, text=True, timeout=6, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return True, f"wsl:{proc.stdout.strip()}"
            return False, "WSL2 distro present (optional: wsl -e sudo apt install -y zeek)"
        except Exception:
            return False, "WSL2/Linux only (optional)"
    return False, "Linux/WSL2 only (not needed on Windows)"


def _python_works(exe: str) -> bool:
    try:
        proc = subprocess.run(
            [exe, "-c", "import sys; print(sys.version_info[:2])"],
            capture_output=True, text=True, timeout=5, check=False,
        )
        return proc.returncode == 0
    except Exception:
        return False


def _winget_install(pkg_id: str, label: str, *, interactive_retry: bool = False, log_fn=None) -> bool:
    if os.name != "nt" or not shutil.which("winget"):
        print(f"  [!] winget unavailable; install {label} manually.")
        return False
    print(f"\nInstalling {label} ({pkg_id}) via winget...")
    if log_fn:
        log_fn(f"winget install {pkg_id}")
    proc = subprocess.run(
        [
            "winget", "install", "--id", pkg_id, "-e",
            "--accept-source-agreements", "--accept-package-agreements",
        ],
        check=False,
    )
    _refresh_windows_path()
    if proc.returncode != 0 and interactive_retry and shutil.which("winget"):
        print(f"  [!] Silent install exited with code {proc.returncode}; retrying {label} interactively...")
        if log_fn:
            log_fn(f"winget install {pkg_id} --interactive retry after exit={proc.returncode}")
        proc = subprocess.run(
            [
                "winget", "install", "--id", pkg_id, "-e", "--interactive",
                "--accept-source-agreements", "--accept-package-agreements",
            ],
            check=False,
        )
        _refresh_windows_path()
    ok = proc.returncode == 0
    print(f"  [{'OK' if ok else '!'}] {label} install exited with code {proc.returncode}")
    if log_fn:
        log_fn(f"winget {pkg_id} exit={proc.returncode}")
    return ok


def resolve_python_executable(root: Path, *, allow_install: bool = False, log_fn=None) -> str:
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
    if allow_install:
        _winget_install("Python.Python.3.12", "Python 3.12", log_fn=log_fn)
        for name in ("python", "python3", "py"):
            found = shutil.which(name)
            if found and _python_works(found):
                return found
    raise RuntimeError(
        "Python 3.10+ not found on PATH.\n"
        "Install Python from https://www.python.org/downloads/ (check 'Add Python to PATH')\n"
        "or double-click setup_and_run.bat."
    )


def ensure_soc_dependencies(py: str, root: Path, *, full_dev: bool = False, ml_extras: bool = False, log_fn=None) -> str:
    check_cmd = [py, "-c", "import fastapi, uvicorn, pydantic, multipart"]
    proc = subprocess.run(check_cmd, capture_output=True, text=True, timeout=10, check=False)
    venv_py = root / ".venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    need_core = proc.returncode != 0

    if need_core or full_dev or ml_extras:
        if not venv_py.is_file():
            print("Creating local virtual environment (.venv)...")
            mk = subprocess.run([py, "-m", "venv", str(root / ".venv")], cwd=str(root), check=False)
            if mk.returncode != 0:
                raise RuntimeError("Failed to create .venv. Check disk space and Python installation.")
        target_py = str(venv_py) if venv_py.is_file() else py
        subprocess.run([target_py, "-m", "pip", "install", "--upgrade", "pip", "-q"], check=False)

        if full_dev and (root / "requirements.txt").is_file():
            print("Installing full SOC + Streamlit + pytest dependencies (requirements.txt)...")
            inst = subprocess.run([target_py, "-m", "pip", "install", "-r", str(root / "requirements.txt")], cwd=str(root), check=False)
            if inst.returncode != 0 and need_core:
                raise RuntimeError("Failed to install requirements.txt.")
        elif need_core:
            print("Installing slim DiodeGuard SOC runtime (fastapi, uvicorn, pydantic)...")
            req = root / "requirements-soc.txt"
            if not req.is_file():
                req = root / "requirements.txt"
            inst = subprocess.run([target_py, "-m", "pip", "install", "-r", str(req)], cwd=str(root), check=False)
            if inst.returncode != 0:
                raise RuntimeError("Failed to install SOC runtime dependencies.")

        if ml_extras:
            print("Installing optional offline ML training packages (scikit-learn, numpy, lightgbm)...")
            subprocess.run([target_py, "-m", "pip", "install", "scikit-learn", "numpy", "lightgbm"], cwd=str(root), check=False)

        verify = subprocess.run([target_py, "-c", "import fastapi, uvicorn, pydantic"], capture_output=True, timeout=10, check=False)
        if verify.returncode != 0:
            raise RuntimeError("Dependencies installed, but importing fastapi/uvicorn failed.")
        if log_fn:
            log_fn(f"Installed Python deps into {target_py} (full_dev={full_dev}, ml_extras={ml_extras})")
        return target_py

    return py


def run_first_time_setup_wizard(
    py: str,
    root: Path,
    *,
    mode: str | None = None,
    log_fn=None,
) -> tuple[str, dict[str, object]]:
    """Run the unified first-time setup wizard for all passive DiodeGuard tools."""
    print("\n" + "=" * 64)
    print("  DiodeGuard First-Time Passive Setup Wizard")
    print("  (Strictly passive tools only — Nmap is intentionally excluded)")
    print("=" * 64)

    dumpcap = _find_binary_tool("dumpcap")
    tshark = _find_binary_tool("tshark")
    live_ok, live_detail = _verify_dumpcap_live(dumpcap)
    suricata = _find_binary_tool("suricata")
    zeek_ok, zeek_detail = _check_zeek_available()
    has_web_dist = (root / "web" / "dist" / "index.html").is_file()

    print(f"  [{'OK' if py else '--'}] Python runtime:       {py}")
    print(f"  [{'OK' if live_ok else '--'}] Wireshark / Npcap:    {live_detail if dumpcap else 'not installed'}")
    print(f"  [{'OK' if suricata else '--'}] Suricata (optional):  {suricata or 'not installed (winget: OISF.Suricata)'}")
    print(f"  [{'OK' if zeek_ok else '--'}] Zeek (optional):      {zeek_detail}")
    print(f"  [{'OK' if has_web_dist else '--'}] React UI bundle:      {'pre-built (web/dist)' if has_web_dist else 'missing (needs Node.js)'}")
    print("-" * 64)

    if mode is None:
        print("Setting up DiodeGuard Passive Tools (zero ML/dev bloat — slim runtime ~15 MB):")
        print("  Python 3.12 + slim SOC deps + Wireshark/Npcap + Suricata + Zeek (if WSL2)")
        print("  Built-in adapters (no install needed): NetFlow v5/v9 · IPFIX · sFlow v5")
        print("  (Hidden flags: --setup-recommended | --setup-minimal | --dev-extras)")
        mode = "tools"

    print(f"\nRunning setup profile: {mode.upper()}")
    if log_fn:
        log_fn(f"setup_wizard mode={mode}")

    install_ws = mode in ("tools", "recommended", "all")
    install_suricata = mode in ("tools", "all")
    install_zeek = mode in ("tools", "all")
    install_dev = mode == "all"
    install_ml = mode == "all"

    # 1. Core / dev / ML Python dependencies
    py = ensure_soc_dependencies(py, root, full_dev=install_dev, ml_extras=install_ml, log_fn=log_fn)

    # 2. Node.js (ONLY if web/dist is missing)
    if not has_web_dist and not shutil.which("npm"):
        _winget_install("OpenJS.NodeJS.LTS", "Node.js LTS", log_fn=log_fn)
    if not has_web_dist and shutil.which("npm") and (root / "web" / "package.json").is_file():
        print("Building web/dist...")
        subprocess.run(["npm", "install", "--no-audit", "--no-fund"], cwd=str(root / "web"), check=False)
        subprocess.run(["npm", "run", "build"], cwd=str(root / "web"), check=False)

    # 3. Wireshark + Npcap (ensure latest VC++ Redistributable first to prevent MSI 1603!)
    if install_ws and not live_ok:
        if os.name == "nt":
            print("\nUpdating Microsoft Visual C++ Redistributable (required by Wireshark 5.x)...")
            _winget_install("Microsoft.VCRedist.2015+.x64", "Visual C++ Redistributable x64", log_fn=log_fn)
        print("\nNote: During Wireshark setup, keep 'Install Npcap' checked so LIVE NETWORK capture works.")
        _winget_install(
            "WiresharkFoundation.Wireshark",
            "Wireshark (dumpcap/tshark + Npcap)",
            interactive_retry=True,
            log_fn=log_fn,
        )
        dumpcap = _find_binary_tool("dumpcap")
        tshark = _find_binary_tool("tshark")
        live_ok, live_detail = _verify_dumpcap_live(dumpcap)
        if not live_ok and os.name == "nt" and sys.stdin and sys.stdin.isatty():
            print("\n" + "-" * 64)
            print("  One quick 10-second step for LIVE NETWORK on Windows:")
            print("  Wireshark's free MSI does not include the Npcap driver.")
            print("  Opening https://npcap.com/#download in your browser...")
            print("  Install Npcap (click I Agree -> Install), then press Enter here.")
            print("-" * 64)
            try:
                webbrowser.open("https://npcap.com/#download")
            except Exception:
                pass
            try:
                input("Press Enter after installing Npcap (or Enter to continue in Demo mode)... ")
            except EOFError:
                pass
            _refresh_windows_path()
            dumpcap = _find_binary_tool("dumpcap")
            tshark = _find_binary_tool("tshark")
            live_ok, live_detail = _verify_dumpcap_live(dumpcap)

    # 4. Suricata (optional cross-sensor DG+S)
    if install_suricata and not suricata:
        _winget_install("OISF.Suricata", "Suricata IDS (passive eve.json)", log_fn=log_fn)
        suricata = _find_binary_tool("suricata")

    # 5. Zeek (optional, ONLY if a WSL2 Linux distro is ALREADY installed — never triggers WSL popup!)
    if install_zeek and not zeek_ok and _wsl_has_distro():
        print("\nChecking WSL2 Zeek install (optional)...")
        try:
            subprocess.run(["wsl", "-e", "bash", "-lc", "which zeek || (sudo apt-get update -qq && sudo apt-get install -y zeek)"], check=False)
        except Exception:
            pass
        zeek_ok, zeek_detail = _check_zeek_available()

    receipt: dict[str, object] = {
        "completed_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "profile": mode,
        "python": py,
        "dumpcap": dumpcap,
        "tshark": tshark,
        "live_capture_ready": live_ok,
        "live_capture_detail": live_detail,
        "suricata": suricata,
        "zeek_ready": zeek_ok,
        "zeek_detail": zeek_detail,
    }
    marker = root / "var" / "state" / ".setup_done"
    marker.parent.mkdir(parents=True, exist_ok=True)
    marker.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    print("\n" + "=" * 64)
    print("  Setup Summary")
    print("=" * 64)
    print(f"  [{'OK' if live_ok else '!!'}] LIVE NETWORK (tshark/Npcap): {live_detail}")
    print(f"  [{'OK' if suricata else '--'}] Suricata (optional):         {suricata or 'not installed'}")
    print(f"  [{'OK' if zeek_ok else '--'}] Zeek (optional):             {zeek_detail}")
    if not live_ok and install_ws:
        print("  [!] Npcap driver is missing or disabled.")
        print("      Install Npcap from https://npcap.com/#download (or re-run Wireshark setup with 'Install Npcap' checked).")
    print("  Tip: Re-run this wizard anytime with:  DiodeGuard.exe --reset-setup")
    print("=" * 64 + "\n")
    return py, receipt


def detect_default_interface() -> str:
    try:
        cs = _load_capture_spool()
        if cs is None:
            return ""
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
        if any(k in low for k in ("wi-fi", "ethernet", "rndis", "usb", "tether", "cellular", "mobile")):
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
                    resp.read(2048)
            except Exception:
                all_ok = False
                break
        if all_ok:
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
    parser.add_argument("--port", type=int, default=8000, help="SOC dashboard port (default 8000 for React/FastAPI)")
    parser.add_argument("--ui", default="react", choices=("react", "streamlit"), help="UI backend: react (default) or streamlit")
    parser.add_argument("--health-port", type=int, default=8787, help="Loopback health server port")
    parser.add_argument("--no-worker", action="store_true", help="Skip background SpoolCollector worker")
    parser.add_argument("--no-health", action="store_true", help="Skip loopback health server")
    parser.add_argument("--no-bootstrap", action="store_true", help="Skip first-run setup wizard and auto-install")
    parser.add_argument("--reset-setup", action="store_true", help="Re-run the first-time setup wizard")
    parser.add_argument("--setup-recommended", action="store_true", help="Non-interactive slim setup (Wireshark/Npcap only)")
    parser.add_argument("--setup-all", "--dev-extras", dest="setup_all", action="store_true", help="Non-interactive setup including optional dev/ML extras (Streamlit, pytest, sklearn, numpy, lightgbm)")
    parser.add_argument("--setup-minimal", action="store_true", help="Non-interactive minimal demo-only setup")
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

    setup_log = ROOT / "var" / "logs" / "setup.log"

    def log(msg: str) -> None:
        if args.dry_run:
            return
        try:
            with setup_log.open("a", encoding="utf-8") as lf:
                lf.write(f"[{time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}] {msg}\n")
        except Exception:
            pass

    forced_mode: str | None = None
    if args.setup_all:
        forced_mode = "all"
    elif args.setup_recommended:
        forced_mode = "recommended"
    elif args.setup_minimal:
        forced_mode = "minimal"

    setup_marker = ROOT / "var" / "state" / ".setup_done"
    need_wizard = (not args.dry_run) and (not args.no_bootstrap) and (
        args.reset_setup or forced_mode is not None or (is_frozen and not setup_marker.exists())
    )

    try:
        py = resolve_python_executable(ROOT, allow_install=(not args.dry_run and not args.no_bootstrap and (is_frozen or need_wizard)), log_fn=log)
        if need_wizard:
            py, _receipt = run_first_time_setup_wizard(py, ROOT, mode=forced_mode, log_fn=log)
        elif not args.dry_run and not args.no_bootstrap and args.ui == "react":
            py = ensure_soc_dependencies(py, ROOT, log_fn=log)
    except RuntimeError as exc:
        print(f"\nERROR: {exc}", file=sys.stderr)
        log(f"FATAL: {exc}")
        _pause_if_frozen(is_frozen)
        raise SystemExit(2)

    log(f"launch frozen={is_frozen} root={ROOT} py={py} auto_iface={args.auto_interface} open_browser={args.open_browser}")

    chosen_iface = args.live_interface
    if not chosen_iface and args.auto_interface:
        chosen_iface = detect_default_interface()
        if chosen_iface:
            print(f"[OK] LIVE NETWORK ready — auto-detected interface #{chosen_iface}")
        else:
            print("[--] No live capture interface ready (running in Demo / PCAP / Spool-watch mode).")
            print("     Run 'DiodeGuard.exe --reset-setup' to install Wireshark + Npcap.")

    commands: list[tuple[str, list[str], bool]] = []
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
            print(f"Note: server is still warming up — open http://127.0.0.1:{args.port} manually.")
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
