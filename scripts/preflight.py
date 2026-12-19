from __future__ import annotations

import argparse
from dataclasses import replace
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.config import RuntimeConfig, load_runtime_config
from diodeguard.service import preflight


def _load_config(args: argparse.Namespace) -> RuntimeConfig:
    config = load_runtime_config(args.config) if args.config else RuntimeConfig()
    overrides = {}
    for arg_name, field_name in (
        ("spool_dir", "spool_dir"),
        ("queue_path", "queue_path"),
        ("output", "alerts_path"),
        ("checkpoint", "checkpoint_path"),
        ("collector_checkpoint", "collector_checkpoint_path"),
        ("health_state", "health_state_path"),
        ("log_path", "log_path"),
        ("lock_path", "lock_path"),
        ("siem_export_path", "siem_export_path"),
    ):
        value = getattr(args, arg_name)
        if value is not None:
            overrides[field_name] = value
    if args.siem_export_format is not None:
        overrides["siem_export_format"] = args.siem_export_format
    if args.min_free_bytes is not None:
        overrides["min_free_bytes"] = args.min_free_bytes
    if overrides:
        config = replace(config, **overrides)
        config.validate()
    return config


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Check local DiodeGuard service paths, permissions and free space "
            "without mutating state or installing anything"
        )
    )
    parser.add_argument("--config", default=None, help="runtime JSON config path")
    parser.add_argument("--spool-dir", default=None)
    parser.add_argument("--queue-path", default=None)
    parser.add_argument("--output", default=None, help="alert JSONL output override")
    parser.add_argument("--checkpoint", default=None)
    parser.add_argument("--collector-checkpoint", default=None)
    parser.add_argument("--health-state", default=None)
    parser.add_argument("--log-path", default=None)
    parser.add_argument("--lock-path", default=None)
    parser.add_argument("--siem-export-path", default=None)
    parser.add_argument("--siem-export-format", default=None)
    parser.add_argument("--min-free-bytes", type=int, default=None)
    args = parser.parse_args()

    try:
        config = _load_config(args)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    report = preflight(config)
    print(json.dumps(report, indent=2, sort_keys=True))
    if not report["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
