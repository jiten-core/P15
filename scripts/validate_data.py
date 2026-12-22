from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.validation import expand_inputs, validate_inputs


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Validate real passive metadata files with DiodeGuard and produce a "
            "read-only coverage/label report"
        )
    )
    parser.add_argument("--input", nargs="+", required=True, help="file(s) or directory")
    parser.add_argument(
        "--input-format",
        choices=("auto", "jsonl", "pcap", "netflow", "ipfix", "sflow", "zeek"),
        default="auto",
    )
    parser.add_argument("--output", default=None, help="optional JSON report path")
    parser.add_argument("--max-events", type=int, default=None)
    parser.add_argument("--source-id", default=None)
    parser.add_argument("--sflow-base-epoch", type=float, default=None)
    parser.add_argument(
        "--label-field", default="label",
        help="optional input field containing benign/class labels for evaluation",
    )
    parser.add_argument("--include-hash", action="store_true", help="compute SHA-256 per input")
    parser.add_argument(
        "--profile",
        choices=("standard", "balanced_live", "public_high_noise"),
        default="standard",
        help="detection sensitivity profile (default: standard)",
    )
    parser.add_argument(
        "--strict", action="store_true",
        help="exit 1 when invalid events or adapter parse errors are found",
    )
    args = parser.parse_args()

    paths = expand_inputs(args.input)
    if not paths:
        parser.error("no supported input files found")
    report = validate_inputs(
        paths,
        input_format=args.input_format,
        max_events=args.max_events,
        source_id=args.source_id,
        base_epoch=args.sflow_base_epoch,
        label_field=args.label_field,
        include_hash=args.include_hash,
        detection_profile=args.profile,
    )
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")
    if args.strict and not report.get("strict_ok", False):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
