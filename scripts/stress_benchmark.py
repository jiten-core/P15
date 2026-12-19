from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.stress import run_stress_benchmark


def main() -> None:
    parser = argparse.ArgumentParser(description="Run deterministic bounded-state stress benchmark")
    parser.add_argument("--events", type=int, default=5000)
    parser.add_argument("--buffer-capacity", type=int, default=64)
    parser.add_argument("--max-events", type=int, default=512)
    parser.add_argument("--max-keys", type=int, default=256)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--output", default=None)
    args = parser.parse_args()
    report = run_stress_benchmark(
        args.events,
        buffer_capacity=args.buffer_capacity,
        max_events=args.max_events,
        max_keys=args.max_keys,
        seed=args.seed,
    )
    text = json.dumps(report, indent=2)
    print(text)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
