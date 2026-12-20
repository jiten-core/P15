"""Plug-and-play DiodeGuard demo launcher.

Ensures the wire-format demo capture (data/wire_demo.pcap) and the trained
ML bundle (models_bundle/) exist, then starts the Streamlit dashboard and
opens it in the browser. Then, in the dashboard sidebar, click
"Load wire-network demo" for the 1-click replay.

Usage:
  python scripts/run_demo.py [--port 8501] [--no-open] [--dry-run] [--skip-train]

--dry-run prints every step it would take (used by tests; starts nothing).
"""

from __future__ import annotations

import argparse
import subprocess
import sys
import time
import urllib.request
import webbrowser
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WIRE_CAPTURE = ROOT / "data" / "wire_demo.pcap"
BUNDLE_MANIFEST = ROOT / "models_bundle" / "bundle.json"


def plan(root: Path = ROOT, port: int = 8501) -> list[str]:
    """Human-readable steps run_demo.main would perform (no side effects)."""
    steps = []
    capture = root / "data" / "wire_demo.pcap"
    if capture.exists():
        steps.append(f"wire capture present: {capture}")
    else:
        steps.append(f"generate wire capture: python scripts/make_wire_capture.py -> {capture}")
    manifest = root / "models_bundle" / "bundle.json"
    if manifest.exists():
        steps.append(f"ML bundle present: {manifest.parent}")
    else:
        steps.append(
            "train ML bundle: python scripts/train_models.py --output-dir models_bundle "
            "--synthetic-samples-per-class 120 --epochs 300"
        )
    steps.append("start dashboard: streamlit run dashboard/app.py")
    steps.append(f"open http://localhost:{port} in the browser")
    return steps


def _run(command: list[str]) -> None:
    print("+", " ".join(command), flush=True)
    subprocess.run(command, check=True, cwd=ROOT)


def _wait_healthy(port: int, timeout_seconds: float = 30.0) -> bool:
    deadline = time.monotonic() + timeout_seconds
    url = f"http://localhost:{port}/_stcore/health"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2) as response:
                if response.status == 200:
                    return True
        except Exception:
            time.sleep(0.5)
    return False


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=8501)
    parser.add_argument("--no-open", action="store_true", help="do not open a browser tab")
    parser.add_argument("--dry-run", action="store_true", help="print the plan and exit")
    parser.add_argument("--skip-train", action="store_true", help="never train a missing bundle")
    args = parser.parse_args(argv)

    if args.dry_run:
        for step in plan(port=args.port):
            print(f"- {step}")
        print("dry-run: nothing started")
        return 0

    if not WIRE_CAPTURE.exists():
        _run([sys.executable, "scripts/make_wire_capture.py"])
    if not BUNDLE_MANIFEST.exists() and not args.skip_train:
        _run([
            sys.executable, "scripts/train_models.py",
            "--output-dir", "models_bundle",
            "--synthetic-samples-per-class", "120",
            "--epochs", "300",
        ])
    elif not BUNDLE_MANIFEST.exists():
        print("ML bundle missing (--skip-train); ML Lab will show the train command.")

    command = [
        sys.executable, "-m", "streamlit", "run", "dashboard/app.py",
        "--server.port", str(args.port),
        "--server.headless", "true",
        "--browser.gatherUsageStats", "false",
    ]
    print("+", " ".join(command), flush=True)
    process = subprocess.Popen(command, cwd=ROOT)
    try:
        if _wait_healthy(args.port):
            url = f"http://localhost:{args.port}"
            print(f"dashboard ready: {url}")
            if not args.no_open:
                webbrowser.open(url)
            print("press Ctrl+C to stop")
            process.wait()
        else:
            print("dashboard did not become healthy in time", file=sys.stderr)
            process.terminate()
            return 1
    except KeyboardInterrupt:
        process.terminate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
