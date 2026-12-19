from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.config import load_runtime_config
from diodeguard.service import (
    SERVICE_NAME,
    preflight,
    render_systemd_unit,
    render_windows_service_script,
)


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Render a systemd unit or PowerShell Windows service installer for "
            "DiodeGuard; never installs, elevates, or starts the service"
        )
    )
    parser.add_argument("--config", required=True, help="runtime JSON config path")
    parser.add_argument("--output", required=True, help="path to write the generated file")
    parser.add_argument(
        "--kind",
        choices=("auto", "systemd", "windows"),
        default="auto",
        help="target service format (auto picks windows on nt, systemd otherwise)",
    )
    parser.add_argument("--service-name", default=SERVICE_NAME)
    parser.add_argument("--python", default=sys.executable, help="Python executable for ExecStart")
    parser.add_argument("--working-directory", default=str(ROOT))
    parser.add_argument("--user", default=None, help="systemd User= value")
    parser.add_argument("--group", default=None, help="systemd Group= value")
    parser.add_argument(
        "--skip-preflight",
        action="store_true",
        help="render even when local preflight checks fail",
    )
    args = parser.parse_args()

    try:
        config = load_runtime_config(args.config)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))

    report = preflight(config)
    if not report["ok"] and not args.skip_preflight:
        print(json.dumps(report, indent=2, sort_keys=True), file=sys.stderr)
        parser.error("preflight failed; fix the reported issues or pass --skip-preflight")

    kind = args.kind
    if kind == "auto":
        kind = "windows" if os.name == "nt" else "systemd"
    if kind == "windows":
        rendered = render_windows_service_script(
            config,
            args.config,
            python_executable=args.python,
            working_directory=args.working_directory,
            service_name=args.service_name,
        )
    else:
        rendered = render_systemd_unit(
            config,
            args.config,
            python_executable=args.python,
            working_directory=args.working_directory,
            service_name=args.service_name,
            user=args.user,
            group=args.group,
        )

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as handle:
        handle.write(rendered)
    summary = {
        "output": str(output),
        "kind": kind,
        "service_name": args.service_name,
        "preflight_ok": report["ok"],
        "preflight_warnings": report["warnings"],
        "bytes": len(rendered.encode("utf-8")),
        "installed": False,
        "elevated": False,
        "note": (
            "Generated only. Review the file and install it with appropriate "
            "administrator privileges outside DiodeGuard."
        ),
    }
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
