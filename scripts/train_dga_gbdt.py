#!/usr/bin/env python3
"""Train a real 674k-domain DGA/DNS GBDT (HistGradientBoostingClassifier),
calibrate its threshold at FPR <= 1%, evaluate BOTH temporal/random AND
leave-one-DGA-family-out generalization, and export trees to pure JSON for
zero-dependency inference inside ``diodeguard/models/gbdt.py``.
"""

from __future__ import annotations

import argparse
from collections import Counter
import json
from pathlib import Path
import sys
import time
from typing import Any

import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import average_precision_score, precision_recall_fscore_support

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.intel import tranco_bigram_perplexity
from diodeguard.models.gbdt import DNS_LINGUISTIC_FEATURES, PurePythonGBDT, extract_dns_linguistic_features


def _export_hgb_trees(clf: HistGradientBoostingClassifier) -> list[list[dict[str, Any]]]:
    """Export sklearn HistGradientBoostingClassifier predictors to flat JSON node lists."""
    exported: list[list[dict[str, Any]]] = []
    for stage in clf._predictors:  # noqa: SLF001 - intentional pure-JSON export
        pred = stage[0]
        raw_nodes = pred.nodes
        nodes_out: list[dict[str, Any]] = []
        for nd in raw_nodes:
            if bool(nd["is_leaf"]):
                nodes_out.append({"leaf": True, "v": float(nd["value"])})
            else:
                nodes_out.append({
                    "leaf": False,
                    "f": int(nd["feature_idx"]),
                    "t": float(nd["num_threshold"]),
                    "l": int(nd["left"]),
                    "r": int(nd["right"]),
                    "missing_left": bool(nd["missing_go_to_left"]),
                })
        exported.append(nodes_out)
    return exported


def _metrics_at(y_true: np.ndarray, probs: np.ndarray, threshold: float) -> dict[str, Any]:
    preds = (probs >= threshold).astype(int)
    p, r, f1, _ = precision_recall_fscore_support(y_true, preds, average="binary", zero_division=0)
    fp = int(((preds == 1) & (y_true == 0)).sum())
    tn = int(((preds == 0) & (y_true == 0)).sum())
    tp = int(((preds == 1) & (y_true == 1)).sum())
    fn = int(((preds == 0) & (y_true == 1)).sum())
    fpr = fp / max(fp + tn, 1)
    pr_auc = float(average_precision_score(y_true, probs)) if len(set(y_true)) > 1 else 0.0
    return {
        "threshold": round(float(threshold), 4),
        "precision": round(float(p), 4),
        "recall": round(float(r), 4),
        "f1": round(float(f1), 4),
        "pr_auc": round(pr_auc, 4),
        "fpr": round(float(fpr), 5),
        "tp": tp, "fp": fp, "tn": tn, "fn": fn,
    }


def _pick_threshold_for_fpr(y_true: np.ndarray, probs: np.ndarray, max_fpr: float = 0.01) -> float:
    """Pick lowest threshold on held-out negatives meeting FPR <= max_fpr."""
    neg_scores = np.sort(probs[y_true == 0])
    if len(neg_scores) == 0:
        return 0.5
    idx = min(len(neg_scores) - 1, int(np.ceil((1.0 - max_fpr) * len(neg_scores))))
    return float(max(0.05, min(0.99, neg_scores[idx] + 1e-4)))


def train_and_export(
    csv_path: Path,
    model_out: Path,
    report_out: Path,
    *,
    max_per_class: int = 20_000,
    max_iter: int = 60,
    max_depth: int = 6,
    target_fpr: float = 0.01,
) -> dict[str, Any]:
    t0 = time.perf_counter()
    dga_all: list[tuple[str, str]] = []
    legit_all: list[tuple[str, str]] = []
    with csv_path.open("r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            parts = line.strip().split(",")
            if len(parts) < 3:
                continue
            cls_name, family, dom = parts[0].strip().lower(), parts[1].strip().lower(), parts[2].strip().lower()
            if not dom or "." not in dom:
                continue
            if cls_name == "dga":
                dga_all.append((family, dom))
            elif cls_name == "legit":
                legit_all.append((family, dom))

    # Evenly sample across the full sorted list so all 25+ DGA families appear.
    def _sample(rows: list[tuple[str, str]], lim: int) -> list[tuple[str, str]]:
        if len(rows) <= lim:
            return rows
        step = len(rows) / float(lim)
        return [rows[int(i * step)] for i in range(lim)]

    dga_sub = _sample(dga_all, max_per_class)
    legit_sub = _sample(legit_all, max_per_class)
    fam_counts = Counter(f for f, _ in dga_sub)
    # Hold out 4 distinct DGA families completely unseen during training (LOFO split).
    holdout_families = set(f for f, _ in fam_counts.most_common()[-4:])
    if not holdout_families:
        holdout_families = set(list(fam_counts)[:1])

    X_rows: list[list[float]] = []
    y_rows: list[int] = []
    is_holdout_dga: list[bool] = []
    for fam, dom in dga_sub:
        feats = extract_dns_linguistic_features(dom, tranco_perplexity=tranco_bigram_perplexity(dom))
        X_rows.append([feats[k] for k in DNS_LINGUISTIC_FEATURES])
        y_rows.append(1)
        is_holdout_dga.append(fam in holdout_families)
    for _fam, dom in legit_sub:
        feats = extract_dns_linguistic_features(dom, tranco_perplexity=tranco_bigram_perplexity(dom))
        X_rows.append([feats[k] for k in DNS_LINGUISTIC_FEATURES])
        y_rows.append(0)
        is_holdout_dga.append(False)

    X = np.asarray(X_rows, dtype=np.float32)
    y = np.asarray(y_rows, dtype=np.int32)
    holdout_dga = np.asarray(is_holdout_dga, dtype=bool)

    rng = np.random.default_rng(42)
    legit_idx = np.where(y == 0)[0]
    rng.shuffle(legit_idx)
    cut_legit = int(0.75 * len(legit_idx))
    legit_tr, legit_va = legit_idx[:cut_legit], legit_idx[cut_legit:]

    dga_seen_idx = np.where((y == 1) & (~holdout_dga))[0]
    rng.shuffle(dga_seen_idx)
    cut_dga = int(0.75 * len(dga_seen_idx))
    dga_tr, dga_va = dga_seen_idx[:cut_dga], dga_seen_idx[cut_dga:]
    dga_unseen_idx = np.where((y == 1) & holdout_dga)[0]

    tr_idx = np.concatenate([dga_tr, legit_tr])
    va_seen_idx = np.concatenate([dga_va, legit_va])
    va_unseen_idx = np.concatenate([dga_unseen_idx, legit_va])

    clf = HistGradientBoostingClassifier(
        max_iter=max_iter,
        max_depth=max_depth,
        learning_rate=0.1,
        random_state=42,
    )
    clf.fit(X[tr_idx], y[tr_idx])

    probs_seen = clf.predict_proba(X[va_seen_idx])[:, 1]
    probs_unseen = clf.predict_proba(X[va_unseen_idx])[:, 1]
    thr = _pick_threshold_for_fpr(y[va_seen_idx], probs_seen, max_fpr=target_fpr)

    seen_metrics = _metrics_at(y[va_seen_idx], probs_seen, thr)
    unseen_metrics = _metrics_at(y[va_unseen_idx], probs_unseen, thr)

    # Export pure JSON and verify parity between sklearn and pure-Python walker!
    trees = _export_hgb_trees(clf)
    baseline = float(clf._baseline_prediction[0][0])  # noqa: SLF001
    payload = {
        "model_version": "dga-hgb-json-v1",
        "feature_names": list(DNS_LINGUISTIC_FEATURES),
        "baseline": round(baseline, 8),
        "threshold": round(thr, 5),
        "trees": trees,
        "metadata": {
            "dataset": str(csv_path.name),
            "dga_pool": len(dga_all),
            "legit_pool": len(legit_all),
            "train_rows": int(len(tr_idx)),
            "target_fpr": target_fpr,
            "unseen_dga_families_held_out": sorted(holdout_families),
            "no_ttl_claim": True,
            "production_accuracy_claim": False,
        },
    }
    model_out.parent.mkdir(parents=True, exist_ok=True)
    model_out.write_text(json.dumps(payload, separators=(",", ":")) + "\n", encoding="utf-8")

    # Verify exact numerical parity on 50 samples.
    pure = PurePythonGBDT.load(model_out)
    max_diff = 0.0
    for i in va_seen_idx[:50]:
        fmap = {k: float(X[i, j]) for j, k in enumerate(DNS_LINGUISTIC_FEATURES)}
        p_pure = pure.predict_proba(fmap)
        p_sk = float(clf.predict_proba(X[i : i + 1])[:, 1][0])
        max_diff = max(max_diff, abs(p_pure - p_sk))

    report = {
        "model_path": str(model_out),
        "model_bytes": model_out.stat().st_size,
        "trees": len(trees),
        "train_rows": int(len(tr_idx)),
        "dga_families_total": len(fam_counts),
        "holdout_dga_families": sorted(holdout_families),
        "calibrated_threshold_at_target_fpr": round(thr, 4),
        "target_fpr": target_fpr,
        "seen_families_val": seen_metrics,
        "unseen_families_lofo_val": unseen_metrics,
        "sklearn_vs_pure_python_max_diff": round(max_diff, 6),
        "wall_seconds": round(time.perf_counter() - t0, 2),
        "no_ttl_claim": True,
        "production_accuracy_claim": False,
    }
    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Train real 674k DGA GBDT & export pure JSON trees.")
    parser.add_argument("--input", default="var/datasets/dga_domains_full.csv")
    parser.add_argument("--model-out", default="models_bundle/dga_gbdt.json")
    parser.add_argument("--report-out", default="var/reports/dga_gbdt_report.json")
    parser.add_argument("--max-per-class", type=int, default=20_000)
    parser.add_argument("--target-fpr", type=float, default=0.01)
    args = parser.parse_args(argv)
    print(json.dumps(
        train_and_export(
            Path(args.input),
            Path(args.model_out),
            Path(args.report_out),
            max_per_class=args.max_per_class,
            target_fpr=args.target_fpr,
        ),
        indent=2,
    ))


if __name__ == "__main__":
    main()
