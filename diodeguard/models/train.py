from __future__ import annotations

import argparse
from datetime import datetime, timezone
import importlib.util
import json
from math import log
from pathlib import Path
from typing import Any

from .inference import (
    ModelArtifact,
    _forest_raw_score,
    _gbdt_raw_logit,
    _logit,
    average_path_length,
    sigmoid,
)

METADATA_KEYS = {
    "timestamp", "flow_id", "threat_class", "scenario_id", "detected_at",
    "source_id", "label", "target", "event_type", "src_ip", "dst_ip",
    "missing_fields",
}


def _sigmoid(value: float) -> float:
    return sigmoid(value)


def average_precision(y_true: list[int], scores: list[float]) -> float:
    if not y_true or len(y_true) != len(scores):
        return 0.0
    positives = sum(1 for y in y_true if int(y) == 1)
    if positives == 0:
        return 0.0
    order = sorted(range(len(scores)), key=lambda i: scores[i], reverse=True)
    tp = fp = 0
    precision_sum = 0.0
    previous_recall = 0.0
    for idx in order:
        if int(y_true[idx]) == 1:
            tp += 1
        else:
            fp += 1
        precision = tp / (tp + fp) if (tp + fp) else 0.0
        recall = tp / positives
        precision_sum += precision * (recall - previous_recall)
        previous_recall = recall
    return round(precision_sum, 6)


def evaluate_predictions(
    y_true: list[int],
    scores: list[float],
    *,
    threshold: float = 0.5,
    timestamps: list[float] | None = None,
    detected_timestamps: list[float] | None = None,
) -> dict[str, Any]:
    if len(y_true) != len(scores):
        raise ValueError("y_true and scores must have equal length")
    tp = fp = tn = fn = 0
    for y, score in zip(y_true, scores):
        predicted = 1 if score >= threshold else 0
        actual = 1 if int(y) == 1 else 0
        if predicted and actual:
            tp += 1
        elif predicted and not actual:
            fp += 1
        elif not predicted and actual:
            fn += 1
        else:
            tn += 1
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0
    false_positive_rate = fp / (fp + tn) if (fp + tn) else 0.0
    fp_per_hour = None
    if timestamps is not None and len(timestamps) == len(y_true) and len(timestamps) >= 2:
        span_seconds = max(timestamps) - min(timestamps)
        if span_seconds > 0:
            fp_per_hour = round(fp / (span_seconds / 3600.0), 4)
    mean_detection_delay_s = None
    if timestamps is not None and detected_timestamps is not None:
        delays = []
        for y, score, ts, detected_ts in zip(y_true, scores, timestamps, detected_timestamps):
            if int(y) == 1 and score >= threshold and detected_ts is not None:
                delays.append(max(0.0, float(detected_ts) - float(ts)))
        if delays:
            mean_detection_delay_s = round(sum(delays) / len(delays), 4)
    return {
        "samples": len(y_true),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": round(precision, 6),
        "recall": round(recall, 6),
        "f1": round(f1, 6),
        "pr_auc": average_precision(y_true, scores),
        "false_positive_rate": round(false_positive_rate, 6),
        "false_positives_per_hour": fp_per_hour,
        "mean_detection_delay_s": mean_detection_delay_s,
        "threshold": threshold,
    }


def _fit_logistic_raw(
    X: list[list[float]],
    y: list[int],
    *,
    epochs: int = 600,
    learning_rate: float = 0.3,
    l2: float = 1e-3,
) -> tuple[list[float], float]:
    n = len(X)
    d = len(X[0]) if n else 0
    weights = [0.0] * d
    bias = 0.0
    positives = sum(1 for label in y if int(label) == 1)
    negatives = n - positives
    class_weight_pos = n / (2.0 * positives) if positives else 1.0
    class_weight_neg = n / (2.0 * negatives) if negatives else 1.0
    for _ in range(max(1, epochs)):
        grad_w = [0.0] * d
        grad_b = 0.0
        for row, label in zip(X, y):
            z = bias + sum(w * x for w, x in zip(weights, row))
            p = _sigmoid(z)
            weight = class_weight_pos if int(label) == 1 else class_weight_neg
            error = (p - int(label)) * weight
            for j in range(d):
                grad_w[j] += error * row[j]
            grad_b += error
        inv_n = 1.0 / max(1, n)
        for j in range(d):
            weights[j] -= learning_rate * (grad_w[j] * inv_n + l2 * weights[j])
        bias -= learning_rate * grad_b * inv_n
    return weights, bias


def _raw_logit(row: list[float], weights: list[float], bias: float) -> float:
    return bias + sum(w * x for w, x in zip(weights, row))


def fit_platt(
    decision_scores: list[float],
    y_true: list[int],
    *,
    epochs: int = 500,
    learning_rate: float = 0.1,
    l2: float = 1e-3,
) -> tuple[float, float]:
    """Fit Platt scaling parameters a, b on raw decision scores."""
    if len(decision_scores) < 2 or len(set(int(v) for v in y_true)) < 2:
        return 1.0, 0.0
    a, b = 1.0, 0.0
    n = len(decision_scores)
    for _ in range(max(1, epochs)):
        grad_a = 0.0
        grad_b = 0.0
        for score, label in zip(decision_scores, y_true):
            p = _sigmoid(a * score + b)
            error = p - int(label)
            grad_a += error * score
            grad_b += error
        a -= learning_rate * (grad_a / n + l2 * (a - 1.0))
        b -= learning_rate * (grad_b / n)
    return round(a, 8), round(b, 8)


def _row_for_training(sample: dict[str, Any], feature_names: list[str]) -> list[Any]:
    return [sample.get(name) for name in feature_names]


def _is_numeric(value: Any) -> bool:
    return value is None or isinstance(value, (int, float, bool))


def _infer_feature_names(samples: list[dict[str, Any]], label_key: str) -> list[str]:
    excluded = set(METADATA_KEYS) | {label_key}
    names: set[str] = set()
    for sample in samples:
        for key, value in sample.items():
            if key in excluded or key == "features":
                continue
            if _is_numeric(value):
                names.add(key)
    return sorted(names)


def _impute_value(value: Any, fallback: float) -> float:
    if value is None or isinstance(value, bool):
        return fallback if value is None else float(value)
    try:
        number = float(value)
    except (TypeError, ValueError):
        return fallback
    if number != number or number in (float("inf"), float("-inf")):
        return fallback
    return number


def available_model_types() -> list[str]:
    """Return locally importable model paths (logistic always available)."""
    options = ["logistic"]
    if importlib.util.find_spec("sklearn") is not None:
        options.append("isolation_forest")
    if importlib.util.find_spec("lightgbm") is not None:
        options.append("lightgbm")
    return options


def _best_f1_threshold(y_true: list[int], scores: list[float]) -> float:
    if not y_true or not scores:
        return 0.5
    candidates = sorted({round(float(score), 6) for score in scores})
    best_threshold = 0.5
    best_f1 = -1.0
    for candidate in candidates:
        metrics = evaluate_predictions(y_true, scores, threshold=candidate)
        if metrics["f1"] > best_f1:
            best_f1 = metrics["f1"]
            best_threshold = candidate
    return round(best_threshold, 6)


def _unpack_and_split(
    records: list[dict[str, Any]],
    *,
    label_key: str,
    feature_names: list[str] | None,
    train_fraction: float,
) -> dict[str, Any]:
    if len(records) < 2:
        raise ValueError("at least two labeled records are required")

    def unpack(record: dict[str, Any]) -> tuple[dict[str, Any], int, Any]:
        nested = record.get("features")
        sample = dict(nested) if isinstance(nested, dict) else {
            k: v for k, v in record.items()
            if k not in (label_key, "timestamp", "threat_class", "scenario_id")
        }
        label = record.get(label_key, record.get("target"))
        if label is None:
            raise ValueError(f"record missing label key {label_key!r}")
        return sample, int(label), record.get("timestamp")

    unpacked = [unpack(record) for record in records]
    if all(item[2] is not None for item in unpacked):
        unpacked.sort(key=lambda item: str(item[2]))
    if feature_names is None:
        names: set[str] = set()
        for sample, _label, _ts in unpacked:
            for key, value in sample.items():
                if _is_numeric(value):
                    names.add(key)
        feature_names = sorted(names)
    if not feature_names:
        raise ValueError("no numeric feature columns found")
    split_index = int(len(unpacked) * train_fraction)
    split_index = max(1, min(len(unpacked) - 1, split_index))
    train_rows = unpacked[:split_index]
    validation_rows = unpacked[split_index:]
    imputer: list[float] = []
    for name in feature_names:
        values = [
            float(sample[name]) for sample, _label, _ts in train_rows
            if sample.get(name) is not None and not isinstance(sample.get(name), bool)
            and isinstance(sample.get(name), (int, float))
        ]
        if values:
            values.sort()
            mid = len(values) // 2
            median = values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2.0
            imputer.append(round(float(median), 6))
        else:
            imputer.append(0.0)

    def dense(rows: list[tuple[dict[str, Any], int, Any]]) -> list[list[float]]:
        return [
            [
                _impute_value(sample.get(name), imputer[index])
                for index, name in enumerate(feature_names)
            ]
            for sample, _label, _ts in rows
        ]

    return {
        "unpacked": unpacked,
        "feature_names": list(feature_names),
        "train_rows": train_rows,
        "validation_rows": validation_rows,
        "imputer": imputer,
        "X_train": dense(train_rows),
        "y_train": [label for _sample, label, _ts in train_rows],
        "X_val": dense(validation_rows),
        "y_val": [label for _sample, label, _ts in validation_rows],
        "split": "time-ordered" if all(item[2] is not None for item in unpacked) else "input-order",
    }


def _train_tree_model(
    records: list[dict[str, Any]],
    *,
    label_key: str,
    feature_names: list[str] | None,
    model_type: str,
    train_fraction: float,
    threshold: float,
    model_version: str,
    calibrate: bool,
    n_estimators: int,
) -> ModelArtifact:
    prepared = _unpack_and_split(
        records,
        label_key=label_key,
        feature_names=feature_names,
        train_fraction=train_fraction,
    )
    feature_names = prepared["feature_names"]
    d = len(feature_names)
    X_train, y_train = prepared["X_train"], prepared["y_train"]
    X_val, y_val = prepared["X_val"], prepared["y_val"]
    imputer = prepared["imputer"]

    if model_type in ("isolation_forest", "sklearn"):
        try:
            from sklearn.ensemble import IsolationForest
        except ImportError as exc:
            raise ImportError(
                "model_type='isolation_forest' requires the optional 'scikit-learn' "
                "package; install scikit-learn or use the pure-Python 'logistic' path"
            ) from exc
        fit_indices = [index for index, label in enumerate(y_train) if int(label) == 0]
        if len(fit_indices) < 2:
            fit_indices = list(range(len(X_train)))
        X_fit = [X_train[index] for index in fit_indices]
        max_samples = min(256, max(2, len(X_fit)))
        estimator = IsolationForest(
            n_estimators=max(10, int(n_estimators)),
            max_samples=max_samples,
            random_state=42,
            contamination="auto",
        )
        estimator.fit(X_fit)
        trees: list[dict[str, Any]] = []
        for sub_tree in estimator.estimators_:
            tree = sub_tree.tree_
            trees.append({
                "feature": [int(v) for v in tree.feature.tolist()],
                "threshold": [float(v) for v in tree.threshold.tolist()],
                "left": [int(v) for v in tree.children_left.tolist()],
                "right": [int(v) for v in tree.children_right.tolist()],
                "n_samples": [float(v) for v in tree.n_node_samples.tolist()],
            })
        normalizer = average_path_length(max_samples)
        temp_artifact = ModelArtifact(
            model_type="isolation_forest",
            model_version=model_version,
            feature_names=feature_names,
            imputer=imputer,
            mean=[0.0] * d,
            scale=[1.0] * d,
            weights=[0.0] * d,
            bias=0.0,
            trees=trees,
            tree_kind="isolation_forest",
            forest_normalizer=normalizer,
        )
        raw_val = [_forest_raw_score(temp_artifact, row) for row in X_val]
        raw_train = [_forest_raw_score(temp_artifact, row) for row in X_train]
        calibration_a, calibration_b = 1.0, 0.0
        calibrated = False
        chosen_threshold = threshold
        if calibrate and len(set(y_val)) >= 2:
            calibration_a, calibration_b = fit_platt(
                [_logit(score) for score in raw_val], y_val
            )
            calibrated = True
            val_scores = [
                sigmoid(calibration_a * _logit(score) + calibration_b)
                for score in raw_val
            ]
        else:
            val_scores = list(raw_val)
            if len(set(y_val)) >= 2:
                chosen_threshold = _best_f1_threshold(y_val, raw_val)
        train_scores = (
            [sigmoid(calibration_a * _logit(score) + calibration_b) for score in raw_train]
            if calibrated else list(raw_train)
        )
        validation_timestamps = None
        if all(item[2] is not None for item in prepared["validation_rows"]):
            validation_timestamps = [
                _timestamp_epoch(ts) for _s, _l, ts in prepared["validation_rows"]
            ]
        metrics = evaluate_predictions(
            y_val, val_scores, threshold=chosen_threshold,
            timestamps=validation_timestamps,
        )
        train_metrics = evaluate_predictions(y_train, train_scores, threshold=chosen_threshold)
        return ModelArtifact(
            model_type="isolation_forest",
            model_version=model_version,
            feature_names=feature_names,
            imputer=imputer,
            mean=[0.0] * d,
            scale=[1.0] * d,
            weights=[0.0] * d,
            bias=0.0,
            calibration_a=calibration_a,
            calibration_b=calibration_b,
            threshold=chosen_threshold,
            trees=trees,
            tree_kind="isolation_forest",
            forest_normalizer=normalizer,
            metadata={
                "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "samples": len(records),
                "train_samples": len(prepared["train_rows"]),
                "validation_samples": len(prepared["validation_rows"]),
                "calibrated": calibrated,
                "validation_metrics": metrics,
                "train_metrics": train_metrics,
                "split": prepared["split"],
                "optional_dependency": "scikit-learn",
                "fit_rows": len(fit_indices),
                "fit_mode": "benign_train_rows" if any(
                    int(y_train[i]) == 0 for i in fit_indices
                ) else "all_train_rows",
                "confidence_note": (
                    "Unsupervised anomaly scores calibrated only if validation "
                    "labels were available; scores are distribution-specific."
                ),
            },
        )

    # LightGBM path
    try:
        import lightgbm as lgb
    except ImportError as exc:
        raise ImportError(
            "model_type='lightgbm' requires the optional 'lightgbm' package; "
            "install lightgbm or use the pure-Python 'logistic' path"
        ) from exc
    try:
        import numpy as np
        X_train_arr = np.asarray(X_train, dtype=float)
        X_val_arr = np.asarray(X_val, dtype=float)
    except ImportError:
        X_train_arr = X_train
        X_val_arr = X_val
    classifier = lgb.LGBMClassifier(
        n_estimators=max(1, int(n_estimators)),
        learning_rate=0.1,
        num_leaves=15,
        random_state=42,
        verbosity=-1,
        n_jobs=1,
    )
    classifier.fit(X_train_arr, y_train)
    dump = classifier.booster_.dump_model()

    def flatten_node(node: dict[str, Any], tree_nodes: dict[str, list[Any]]) -> int:
        index = len(tree_nodes["feature"])
        if "split_feature" not in node:
            tree_nodes["feature"].append(-1)
            tree_nodes["threshold"].append(0.0)
            tree_nodes["left"].append(-1)
            tree_nodes["right"].append(-1)
            tree_nodes["value"].append(float(node.get("leaf_value", 0.0)))
            return index
        decision_type = str(node.get("decision_type", "<="))
        if decision_type.strip() != "<=":
            raise ValueError(
                f"unsupported LightGBM decision_type {decision_type!r} in exported tree"
            )
        tree_nodes["feature"].append(int(node["split_feature"]))
        tree_nodes["threshold"].append(float(node.get("threshold", 0.0)))
        tree_nodes["left"].append(-1)
        tree_nodes["right"].append(-1)
        tree_nodes["value"].append(0.0)
        left_index = flatten_node(node["left_child"], tree_nodes)
        right_index = flatten_node(node["right_child"], tree_nodes)
        tree_nodes["left"][index] = left_index
        tree_nodes["right"][index] = right_index
        return index

    trees = []
    for tree_info in dump.get("tree_info", []):
        structure = tree_info.get("tree_structure")
        if not isinstance(structure, dict):
            continue
        nodes: dict[str, list[Any]] = {
            "feature": [], "threshold": [], "left": [], "right": [], "value": [],
        }
        flatten_node(structure, nodes)
        trees.append(nodes)
    base_score = 0.0
    try:
        raw_prediction = classifier.predict(X_train_arr[:1], raw_score=True)
        boost_raw = float(raw_prediction[0])
        temp_artifact = ModelArtifact(
            model_type="lightgbm", model_version=model_version,
            feature_names=feature_names, imputer=imputer,
            mean=[0.0] * d, scale=[1.0] * d, weights=[0.0] * d,
            bias=0.0, trees=trees, tree_kind="gbdt",
        )
        base_score = boost_raw - _gbdt_raw_logit(temp_artifact, X_train[0])
    except Exception:
        base_score = 0.0
    temp_artifact = ModelArtifact(
        model_type="lightgbm", model_version=model_version,
        feature_names=feature_names, imputer=imputer,
        mean=[0.0] * d, scale=[1.0] * d, weights=[0.0] * d,
        bias=0.0, trees=trees, tree_kind="gbdt", base_score=base_score,
    )
    val_logits = [_gbdt_raw_logit(temp_artifact, row) for row in X_val]
    train_logits = [_gbdt_raw_logit(temp_artifact, row) for row in X_train]
    calibration_a, calibration_b = 1.0, 0.0
    calibrated = False
    if calibrate and len(set(y_val)) >= 2:
        calibration_a, calibration_b = fit_platt(val_logits, y_val)
        calibrated = True
    val_scores = [
        sigmoid(calibration_a * logit_value + calibration_b)
        for logit_value in val_logits
    ]
    train_scores = [
        sigmoid(calibration_a * logit_value + calibration_b)
        for logit_value in train_logits
    ]
    validation_timestamps = None
    if all(item[2] is not None for item in prepared["validation_rows"]):
        validation_timestamps = [
            _timestamp_epoch(ts) for _s, _l, ts in prepared["validation_rows"]
        ]
    metrics = evaluate_predictions(
        y_val, val_scores, threshold=threshold,
        timestamps=validation_timestamps,
    )
    train_metrics = evaluate_predictions(y_train, train_scores, threshold=threshold)
    return ModelArtifact(
        model_type="lightgbm",
        model_version=model_version,
        feature_names=feature_names,
        imputer=imputer,
        mean=[0.0] * d,
        scale=[1.0] * d,
        weights=[0.0] * d,
        bias=0.0,
        calibration_a=calibration_a,
        calibration_b=calibration_b,
        threshold=threshold,
        trees=trees,
        tree_kind="gbdt",
        base_score=base_score,
        metadata={
            "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "samples": len(records),
            "train_samples": len(prepared["train_rows"]),
            "validation_samples": len(prepared["validation_rows"]),
            "calibrated": calibrated,
            "validation_metrics": metrics,
            "train_metrics": train_metrics,
            "split": prepared["split"],
            "optional_dependency": "lightgbm",
            "num_trees": len(trees),
            "num_leaves_limit": 15,
            "confidence_note": "Boosted-tree scores calibrated only on the local validation split.",
        },
    )


def train_classifier(
    records: list[dict[str, Any]],
    *,
    label_key: str = "label",
    feature_names: list[str] | None = None,
    model_type: str = "logistic",
    train_fraction: float = 0.7,
    epochs: int = 600,
    learning_rate: float = 0.3,
    l2: float = 1e-3,
    threshold: float = 0.5,
    model_version: str = "logistic-v0.1",
    calibrate: bool = True,
    n_estimators: int = 100,
) -> ModelArtifact:
    if model_type in ("isolation_forest", "sklearn", "lightgbm"):
        return _train_tree_model(
            records,
            label_key=label_key,
            feature_names=feature_names,
            model_type=model_type,
            train_fraction=train_fraction,
            threshold=threshold,
            model_version=model_version,
            calibrate=calibrate,
            n_estimators=n_estimators,
        )
    if model_type != "logistic":
        raise ValueError(f"unsupported model_type: {model_type!r}")
    if len(records) < 2:
        raise ValueError("at least two labeled records are required")

    def unpack(record: dict[str, Any]) -> tuple[dict[str, Any], int, Any]:
        nested = record.get("features")
        sample = dict(nested) if isinstance(nested, dict) else {
            k: v for k, v in record.items() if k not in (label_key, "timestamp", "threat_class", "scenario_id")
        }
        label = record.get(label_key, record.get("target"))
        if label is None:
            raise ValueError(f"record missing label key {label_key!r}")
        return sample, int(label), record.get("timestamp")

    unpacked = [unpack(record) for record in records]
    if all(item[2] is not None for item in unpacked):
        unpacked.sort(key=lambda item: str(item[2]))
    if feature_names is None:
        feature_names = _infer_feature_names([item[0] for item in unpacked], label_key)
    if not feature_names:
        raise ValueError("no numeric feature columns found")
    split_index = int(len(unpacked) * train_fraction)
    split_index = max(1, min(len(unpacked) - 1, split_index))
    train_rows = unpacked[:split_index]
    validation_rows = unpacked[split_index:]

    # Impute from training medians/means; never silently treat missing as observable zero.
    imputer: list[float] = []
    for name in feature_names:
        values = [
            float(sample[name]) for sample, _label, _ts in train_rows
            if sample.get(name) is not None and not isinstance(sample.get(name), bool)
            and isinstance(sample.get(name), (int, float))
        ]
        if values:
            values.sort()
            mid = len(values) // 2
            median = values[mid] if len(values) % 2 else (values[mid - 1] + values[mid]) / 2.0
            imputer.append(round(float(median), 6))
        else:
            imputer.append(0.0)

    def dense(rows: list[tuple[dict[str, Any], int, Any]]) -> list[list[float]]:
        matrix = []
        for sample, _label, _ts in rows:
            matrix.append([
                _impute_value(sample.get(name), imputer[index])
                for index, name in enumerate(feature_names)
            ])
        return matrix

    X_train = dense(train_rows)
    y_train = [label for _sample, label, _ts in train_rows]
    X_val = dense(validation_rows)
    y_val = [label for _sample, label, _ts in validation_rows]
    d = len(feature_names)
    n = len(X_train)
    means = [
        sum(row[j] for row in X_train) / n
        for j in range(d)
    ]
    scales = []
    for j in range(d):
        variance = sum((row[j] - means[j]) ** 2 for row in X_train) / max(1, n)
        scales.append(variance ** 0.5 if variance > 0 else 1.0)

    def standardize(matrix: list[list[float]]) -> list[list[float]]:
        return [
            [(row[j] - means[j]) / (scales[j] or 1.0) for j in range(d)]
            for row in matrix
        ]

    X_train_std = standardize(X_train)
    X_val_std = standardize(X_val)
    weights, bias = _fit_logistic_raw(
        X_train_std, y_train, epochs=epochs, learning_rate=learning_rate, l2=l2
    )

    calibration_a, calibration_b = 1.0, 0.0
    validation_logits = [_raw_logit(row, weights, bias) for row in X_val_std]
    calibrated = False
    if calibrate and len(set(y_val)) >= 2:
        calibration_a, calibration_b = fit_platt(validation_logits, y_val)
        calibrated = True
    calibrated_scores = [
        _sigmoid(calibration_a * logit + calibration_b) for logit in validation_logits
    ]
    metrics = evaluate_predictions(
        y_val,
        calibrated_scores,
        threshold=threshold,
        timestamps=[
            _timestamp_epoch(ts) for _sample, _label, ts in validation_rows if ts is not None
        ] if all(ts is not None for _s, _l, ts in validation_rows) else None,
    )
    train_scores = [
        _sigmoid(calibration_a * _raw_logit(row, weights, bias) + calibration_b)
        for row in X_train_std
    ]
    train_metrics = evaluate_predictions(y_train, train_scores, threshold=threshold)
    artifact = ModelArtifact(
        model_type=model_type,
        model_version=model_version,
        feature_names=list(feature_names),
        imputer=imputer,
        mean=means,
        scale=scales,
        weights=weights,
        bias=bias,
        calibration_a=calibration_a,
        calibration_b=calibration_b,
        threshold=threshold,
        metadata={
            "trained_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "samples": len(records),
            "train_samples": len(train_rows),
            "validation_samples": len(validation_rows),
            "calibrated": calibrated,
            "validation_metrics": metrics,
            "train_metrics": train_metrics,
            "split": "time-ordered" if all(item[2] is not None for item in unpacked) else "input-order",
            "confidence_note": "Model scores are probabilities only for the validated data distribution.",
        },
    )
    return artifact


def _timestamp_epoch(value: Any) -> float:
    if isinstance(value, (int, float)):
        return float(value)
    text = str(value).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            from datetime import timezone as _tz
            dt = dt.replace(tzinfo=_tz.utc)
        return dt.timestamp()
    except ValueError:
        return 0.0


def load_labeled_jsonl(path: str | Path) -> list[dict[str, Any]]:
    records: list[dict[str, Any]] = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            record = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(record, dict):
            records.append(record)
    return records


def main() -> None:
    parser = argparse.ArgumentParser(description="Train a labeled DiodeGuard feature classifier")
    parser.add_argument("--input", required=True, help="JSONL records with a label and feature fields")
    parser.add_argument("--output", required=True, help="output model artifact JSON path")
    parser.add_argument("--label-key", default="label")
    parser.add_argument("--feature-names", help="comma-separated feature column names")
    parser.add_argument("--model-type", default="logistic")
    parser.add_argument("--model-version", default="logistic-v0.1")
    parser.add_argument("--epochs", type=int, default=600)
    parser.add_argument("--train-fraction", type=float, default=0.7)
    parser.add_argument("--threshold", type=float, default=0.5)
    args = parser.parse_args()
    records = load_labeled_jsonl(args.input)
    feature_names = [name.strip() for name in args.feature_names.split(",")] if args.feature_names else None
    artifact = train_classifier(
        records,
        label_key=args.label_key,
        feature_names=feature_names,
        model_type=args.model_type,
        model_version=args.model_version,
        epochs=args.epochs,
        train_fraction=args.train_fraction,
        threshold=args.threshold,
    )
    artifact.save(args.output)
    print(json.dumps({
        "model_version": artifact.model_version,
        "output": args.output,
        "metadata": artifact.metadata,
    }, indent=2))


if __name__ == "__main__":
    main()
