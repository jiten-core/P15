from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.benchmark import run_benchmark
from diodeguard.synthetic import generate_traffic_lines


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure local JSONL replay throughput")
    parser.add_argument("--input", help="JSONL file or capture replay input")
    parser.add_argument(
        "--synthetic-events",
        type=int,
        default=0,
        help="generate N deterministic synthetic metadata events instead of reading --input",
    )
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--output", help="optional path to write the JSON benchmark report")
    parser.add_argument("--source-id", default="benchmark-replay")
    parser.add_argument(
        "--repeat",
        type=int,
        default=1,
        help="repeat the input stream with monotonic timestamp offsets to measure sustained replay",
    )
    parser.add_argument(
        "--skip-memory-pass",
        action="store_true",
        help="skip the separate tracemalloc memory pass for faster timing-only runs",
    )
    args = parser.parse_args()
    if args.synthetic_events > 0:
        lines = generate_traffic_lines(args.synthetic_events, seed=args.seed)
        report = run_benchmark(
            lines,
            source_id=args.source_id,
            repeats=args.repeat,
            measure_memory=not args.skip_memory_pass,
        )
        report["input_profile"]["source"] = (
            f"<synthetic:{args.synthetic_events}:seed={args.seed}>"
        )
    elif args.input:
        report = run_benchmark(
            args.input,
            source_id=args.source_id,
            repeats=args.repeat,
            measure_memory=not args.skip_memory_pass,
        )
    else:
        parser.error("provide --input or --synthetic-events N")
    text = json.dumps(report, indent=2)
    print(text)
    if args.output:
        output_path = Path(args.output)
        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
