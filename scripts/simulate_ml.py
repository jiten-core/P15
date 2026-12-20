from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.models.simulation import run_ml_simulation


def main() -> None:
    parser = argparse.ArgumentParser(
        description=(
            "Train a synthetic per-class ML bundle and score a local passive input "
            "fixture (simulation only; never changes heuristic alerts)"
        )
    )
    parser.add_argument("--input", default="data/demo_flows.jsonl")
    parser.add_argument("--input-format", default="auto")
    parser.add_argument("--report", required=True, help="output simulation report JSON")
    parser.add_argument("--samples-per-class", type=int, default=60)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--epochs", type=int, default=200)
    parser.add_argument("--max-records", type=int, default=500)
    parser.add_argument("--no-calibrate", action="store_true")
    args = parser.parse_args()

    report = run_ml_simulation(
        args.input,
        input_format=args.input_format,
        samples_per_class=args.samples_per_class,
        seed=args.seed,
        epochs=args.epochs,
        max_records=args.max_records,
        calibrate=not args.no_calibrate,
    )
    output = Path(args.report)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    scoring = report["scoring"]
    print(json.dumps({
        "report": str(output),
        "report_type": report["report_type"],
        "production_accuracy_claim": report["production_accuracy_claim"],
        "records_scored": scoring["records_scored"],
        "records_flagged": scoring["records_flagged"],
        "top_class_counts": scoring["top_class_counts"],
        "macro_average": report["training"]["macro_average"],
        "disclosure": report["disclosure"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
