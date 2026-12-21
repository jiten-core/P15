#!/usr/bin/env python3
"""Compare Rules-Only vs. ML Bundle-Only vs. Rules+ML (ablation study).

Writes a JSON report (``var/reports/ablation.json``) that the AI / ML Lab tab
displays directly, plus prints a judge-ready Markdown table.
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.adapters.jsonl import JSONLAdapter  # noqa: E402
from diodeguard.models.bundle import ModelBundle  # noqa: E402
from diodeguard.models.simulation import score_bundle_records  # noqa: E402
from diodeguard.models.export import export_feature_records  # noqa: E402
from diodeguard.pipeline import StreamPipeline, run_adapter  # noqa: E402
from diodeguard.schema import THREAT_CLASSES, parse_timestamp  # noqa: E402


def run_ablation(dataset_path: Path, bundle_dir: Path) -> dict[str, object]:
    events = list(JSONLAdapter(dataset_path, source_id="ablation").iter_events())
    first_attack_epoch: dict[str, float] = {}
    for ev in events:
        cls = str(ev.get("threat_class") or "")
        if cls in THREAT_CLASSES and cls not in first_attack_epoch:
            first_attack_epoch[cls] = parse_timestamp(str(ev["timestamp"]))

    # 1. Rules-only streaming pass
    pipeline = StreamPipeline()
    rule_alerts = list(run_adapter(JSONLAdapter(dataset_path, source_id="ablation"), pipeline))
    rules_by_class: dict[str, list[dict[str, object]]] = {c: [] for c in THREAT_CLASSES}
    for alert in rule_alerts:
        rules_by_class.setdefault(str(alert["threat_class"]), []).append(alert)

    # 2. ML bundle-only scoring on exported feature snapshots
    from diodeguard.adapters import create_adapter

    bundle = ModelBundle.load(bundle_dir)
    features = list(export_feature_records(create_adapter(dataset_path, format="auto")))
    ml_result = score_bundle_records(bundle, features)
    triggers = ml_result.get("class_trigger_counts") or {}
    ml_by_class: dict[str, int] = {c: int(triggers.get(c, 0)) for c in THREAT_CLASSES}

    per_class: dict[str, dict[str, object]] = {}
    for cls in THREAT_CLASSES:
        r_hits = rules_by_class.get(cls, [])
        ml_hits = ml_by_class.get(cls, 0)
        latency_s = None
        if r_hits and cls in first_attack_epoch:
            first_alert_ep = min(parse_timestamp(str(a["timestamp"])) for a in r_hits)
            latency_s = round(max(0.0, first_alert_ep - first_attack_epoch[cls]), 3)
        per_class[cls] = {
            "rules_detected": bool(r_hits),
            "rules_alert_count": len(r_hits),
            "rules_detection_delay_s": latency_s,
            "ml_flagged_records": ml_hits,
            "ml_detected": ml_hits > 0,
            "fused_detected": bool(r_hits) or (ml_hits > 0),
        }

    return {
        "dataset": str(dataset_path),
        "bundle": str(bundle_dir),
        "events": len(events),
        "rules_total_alerts": len(rule_alerts),
        "ml_total_flagged": int(ml_result.get("records_flagged", 0)),
        "per_class": per_class,
        "disclosure": (
            "Local ablation comparison on supplied file only. Shows how deterministic "
            "rules and the pure-Python ML bundle complement each other; not a production accuracy claim."
        ),
        "production_accuracy_claim": False,
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run Rules vs. ML vs. Rules+ML ablation report.")
    parser.add_argument("--dataset", default="data/demo_flows.jsonl")
    parser.add_argument("--bundle", default="var/corpus/models_bundle_heavy")
    parser.add_argument("--output", default="var/reports/ablation.json")
    args = parser.parse_args(argv)

    bundle_dir = Path(args.bundle)
    if not (bundle_dir / "bundle.json").is_file():
        bundle_dir = ROOT / "models_bundle"
    report = run_ablation(Path(args.dataset), bundle_dir)
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")

    print("| Threat Class | Rules Only | ML Bundle Only | Rules + ML | Rules Delay (s) |")
    print("|---|---:|---:|---:|---:|")
    for cls, row in report["per_class"].items():  # type: ignore[union-attr]
        r_mark = f"YES ({row['rules_alert_count']})" if row["rules_detected"] else "NO"
        m_mark = f"YES ({row['ml_flagged_records']})" if row["ml_detected"] else "NO"
        f_mark = "YES" if row["fused_detected"] else "NO"
        delay = row["rules_detection_delay_s"]
        print(f"| `{cls}` | {r_mark} | {m_mark} | {f_mark} | {delay if delay is not None else 'n/a'} |")
    print(f"\nSaved: {out_path}")


if __name__ == "__main__":
    main()
