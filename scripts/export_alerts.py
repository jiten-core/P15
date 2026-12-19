from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.exporters import SUPPORTED_EXPORT_FORMATS, export_alert_file


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Export local DiodeGuard alerts to SIEM-ready local files (no network)"
    )
    parser.add_argument("--input", required=True, help="alert JSONL path")
    parser.add_argument("--output", required=True, help="output file path")
    parser.add_argument(
        "--format", choices=SUPPORTED_EXPORT_FORMATS, default="cef",
        help="CEF, ECS-style JSON, CSV, or normalized JSONL",
    )
    parser.add_argument("--append", action="store_true", help="append instead of overwrite")
    args = parser.parse_args()
    summary = export_alert_file(
        args.input, args.output, format=args.format, append=args.append
    )
    print(json.dumps(summary, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
