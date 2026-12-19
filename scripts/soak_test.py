from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.soak import run_soak


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Run a deterministic local soak check over synthetic passive metadata: "
            "latency percentiles, memory, bounded state, invariants and checkpoint restore"
        )
    )
    parser.add_argument("--events", type=int, default=2000)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--max-events", type=int, default=512)
    parser.add_argument("--max-keys", type=int, default=256)
    parser.add_argument("--max-fanout", type=int, default=128)
    parser.add_argument("--restore-at", type=int, default=None)
    parser.add_argument("--output", default=None, help="optional JSON report path")
    args = parser.parse_args()
    try:
        report = run_soak(
            args.events,
            seed=args.seed,
            max_events=args.max_events,
            max_keys=args.max_keys,
            max_fanout=args.max_fanout,
            restore_at=args.restore_at,
        )
    except ValueError as exc:
        parser.error(str(exc))
    text = json.dumps(report, indent=2, sort_keys=True)
    print(text)
    if args.output:
        output = Path(args.output)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(text + "\n", encoding="utf-8")
    if not report["ok"]:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
