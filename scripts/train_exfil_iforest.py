#!/usr/bin/env python3
"""Train a benign-only IsolationForest for slow-drip data exfiltration,
calibrate its threshold strictly on held-out benign traffic (target FPR <= 1%),
and honestly compare against deterministic asymmetry rules on held-out data.
"""

from __future__ import annotations

import argparse
import json
import math
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
from sklearn.ensemble import IsolationForest
from sklearn.metrics import average_precision_score, precision_recall_fscore_support

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

EXFIL_FEATURES = (
    "log_sustained_bytes_out",
    "log_sustained_bytes_in",
    "log_out_in_ratio",
    "log_sustained_rate",
    "large_flow_count",
    "log_bytes_per_packet",
)


def _extract_vec(rec: dict[str, Any]) -> list[float]:
    feats = rec.get("features") if isinstance(rec.get("features"), dict) else rec
    bo = max(float(feats.get("sustained_bytes_out") or feats.get("bytes_out") or 0.0), 0.0)
    bi = max(float(feats.get("sustained_bytes_in") or feats.get("bytes_in") or 0.0), 0.0)
    rate = max(float(feats.get("sustained_outbound_rate_bytes_per_s") or feats.get("bytes_per_sec") or 0.0), 0.0)
    large_cnt = max(float(feats.get("large_flow_count") or 0.0), 0.0)
    bpp = max(float(feats.get("tls_packet_size_summary.bytes_per_packet") or 0.0), 0.0)
    ratio = feats.get("sustained_out_in_ratio") or feats.get("out_in_byte_ratio")
    if ratio is None:
        ratio = bo / max(bi, 1.0)
    return [
        math.log1p(bo),
        math.log1p(bi),
        math.log1p(max(float(ratio), 0.0)),
        math.log1p(rate),
        large_cnt,
        math.log1p(bpp),
    ]


def train_and_evaluate(
    heavy_features_path: Path,
    report_out: Path,
    *,
    target_fpr: float = 0.01,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    benign: list[list[float]] = []
    exfil: list[list[float]] = []
    rule_benign: list[int] = []
    rule_exfil: list[int] = []

    with heavy_features_path.open("r", encoding="utf-8") as fh:
        for line in fh:
            if not line.strip():
                continue
            rec = json.loads(line)
            tc = str(rec.get("threat_class") or "benign")
            if tc not in ("benign", "data_exfiltration"):
                continue
            feats = rec.get("features") if isinstance(rec.get("features"), dict) else rec
            bo = float(feats.get("sustained_bytes_out") or feats.get("bytes_out") or 0.0)
            ratio = float(feats.get("sustained_out_in_ratio") or feats.get("out_in_byte_ratio") or 0.0)
            rule_hit = 1 if (bo >= 100_000.0 and ratio >= 8.0) else 0
            vec = _extract_vec(rec)
            if tc == "benign":
                benign.append(vec)
                rule_benign.append(rule_hit)
            else:
                exfil.append(vec)
                rule_exfil.append(rule_hit)

    Xb = np.asarray(benign, dtype=np.float32)
    Xe = np.asarray(exfil, dtype=np.float32)
    # Chronological 70/30 split within benign and exfil (no random shuffle).
    b_cut = int(0.7 * len(Xb))
    e_cut = int(0.7 * len(Xe))
    Xb_tr, Xb_va = Xb[:b_cut], Xb[b_cut:]
    Xe_va = Xe[e_cut:]

    # Train strictly on BENIGN flows only (true unsupervised anomaly hunter).
    model = IsolationForest(
        n_estimators=128,
        max_samples=min(512, len(Xb_tr)),
        contamination="auto",
        random_state=42,
    )
    model.fit(Xb_tr)

    # Higher score = more anomalous (-score_samples).
    s_b_va = -model.score_samples(Xb_va)
    s_e_va = -model.score_samples(Xe_va)
    # Calibrate threshold strictly on held-out benign traffic for target FPR <= 1%.
    s_b_sorted = np.sort(s_b_va)
    thr_idx = min(len(s_b_sorted) - 1, int(np.ceil((1.0 - target_fpr) * len(s_b_sorted))))
    threshold = float(s_b_sorted[thr_idx])

    y_va = np.concatenate([np.zeros(len(s_b_va), dtype=int), np.ones(len(s_e_va), dtype=int)])
    s_va = np.concatenate([s_b_va, s_e_va])
    preds_if = (s_va >= threshold).astype(int)
    p_if, r_if, f1_if, _ = precision_recall_fscore_support(y_va, preds_if, average="binary", zero_division=0)
    fp_if = int(((preds_if == 1) & (y_va == 0)).sum())
    tn_if = int(((preds_if == 0) & (y_va == 0)).sum())
    pr_auc_if = float(average_precision_score(y_va, s_va))

    # Compare against deterministic rule baseline on the exact same held-out slice.
    preds_rule = np.asarray(rule_benign[b_cut:] + rule_exfil[e_cut:], dtype=int)
    p_ru, r_ru, f1_ru, _ = precision_recall_fscore_support(y_va, preds_rule, average="binary", zero_division=0)
    fp_ru = int(((preds_rule == 1) & (y_va == 0)).sum())
    tn_ru = int(((preds_rule == 0) & (y_va == 0)).sum())

    report = {
        "model": "IsolationForest (benign-only unsupervised)",
        "features": list(EXFIL_FEATURES),
        "dataset": str(heavy_features_path.name),
        "benign_train_rows": int(len(Xb_tr)),
        "val_benign_rows": int(len(Xb_va)),
        "val_exfil_rows": int(len(Xe_va)),
        "target_fpr": target_fpr,
        "calibrated_threshold": round(threshold, 5),
        "isolation_forest_val": {
            "precision": round(float(p_if), 4),
            "recall": round(float(r_if), 4),
            "f1": round(float(f1_if), 4),
            "pr_auc": round(pr_auc_if, 4),
            "fpr": round(fp_if / max(fp_if + tn_if, 1), 5),
            "fp": fp_if,
            "tn": tn_if,
        },
        "deterministic_rule_val": {
            "precision": round(float(p_ru), 4),
            "recall": round(float(r_ru), 4),
            "f1": round(float(f1_ru), 4),
            "fpr": round(fp_ru / max(fp_ru + tn_ru, 1), 5),
            "fp": fp_ru,
            "tn": tn_ru,
        },
        "wall_seconds": round(time.perf_counter() - t0, 2),
        "honest_note": (
            "Trained on heavy_features.jsonl benign flows (synthetic wire-format corpus); "
            "re-run on real enterprise exfil/MAWI PCAPs before field accuracy claims."
        ),
        "production_accuracy_claim": False,
    }
    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Train benign-only IsolationForest calibrated at FPR <= target.")
    parser.add_argument("--input", default="var/corpus/heavy_features.jsonl")
    parser.add_argument("--report-out", default="var/reports/exfil_iforest.json")
    parser.add_argument("--target-fpr", type=float, default=0.01)
    args = parser.parse_args(argv)
    print(json.dumps(train_and_evaluate(Path(args.input), Path(args.report_out), target_fpr=args.target_fpr), indent=2))


if __name__ == "__main__":
    main()
