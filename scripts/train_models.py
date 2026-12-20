from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.models.bundle import build_evaluation_report, train_per_class_bundle
from diodeguard.models.train import load_labeled_jsonl
from diodeguard.synthetic import generate_feature_dataset, write_feature_dataset


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Train per-class DiodeGuard models (one-vs-rest bundle) and write evaluation report"
    )
    parser.add_argument("--dataset", default=None, help="labeled JSONL feature dataset")
    parser.add_argument("--output-dir", required=True)
    parser.add_argument("--model-type", default="auto")
    parser.add_argument("--synthetic-samples-per-class", type=int, default=120)
    parser.add_argument("--seed", type=int, default=1337)
    parser.add_argument("--train-fraction", type=float, default=0.7)
    parser.add_argument("--epochs", type=int, default=400)
    parser.add_argument("--no-calibrate", action="store_true")
    parser.add_argument("--dataset-output", default=None, help="optional path to write generated synthetic features")
    parser.add_argument("--report", default=None, help="optional evaluation report JSON path")
    args = parser.parse_args()

    if args.dataset:
        records = load_labeled_jsonl(args.dataset)
        dataset_source = args.dataset
    else:
        records = generate_feature_dataset(
            args.synthetic_samples_per_class, seed=args.seed
        )
        dataset_source = (
            f"synthetic:samples_per_class={args.synthetic_samples_per_class},seed={args.seed}"
        )
        if args.dataset_output:
            write_feature_dataset(
                args.dataset_output, args.synthetic_samples_per_class, seed=args.seed
            )
    bundle = train_per_class_bundle(
        records,
        model_type=args.model_type,
        train_fraction=args.train_fraction,
        calibrate=not args.no_calibrate,
        epochs=args.epochs,
    )
    output_dir = bundle.save(args.output_dir)
    report = build_evaluation_report(bundle)
    report["dataset_source"] = dataset_source
    report["production_accuracy_claim"] = False
    report_path = Path(args.report) if args.report else output_dir / "evaluation_report.json"
    report_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps({
        "output_dir": str(output_dir),
        "report": str(report_path),
        "classes": list(bundle.models),
        "selected_models": {
            threat_class: entry["selected_model_type"]
            for threat_class, entry in bundle.metadata["class_models"].items()
        },
        "macro_average": report["macro_average"],
        "disclosure": report["disclosure"],
    }, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
