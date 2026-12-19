from __future__ import annotations

from dataclasses import asdict, dataclass, field
import json
from math import exp, log
from pathlib import Path
from typing import Any

EULER_GAMMA = 0.5772156649015329


def sigmoid(value: float) -> float:
    if value >= 0:
        z = exp(-min(value, 700.0))
        return 1.0 / (1.0 + z)
    z = exp(max(value, -700.0))
    return z / (1.0 + z)


def _logit(probability: float) -> float:
    clamped = min(max(float(probability), 1e-6), 1.0 - 1e-6)
    return log(clamped / (1.0 - clamped))


def average_path_length(samples: float) -> float:
    """Expected path length of an unsuccessful BST search (Isolation Forest c(n))."""
    n = float(samples)
    if n <= 1.0:
        return 0.0
    return 2.0 * (log(n - 1.0) + EULER_GAMMA) - 2.0 * (n - 1.0) / n


def _safe_float(value: Any, fallback: float) -> float:
    if value is None or isinstance(value, bool):
        return fallback if value is None else float(value)
    try:
        number = float(value)
    except (TypeError, ValueError):
        return fallback
    if number != number or number in (float("inf"), float("-inf")):
        return fallback
    return number


@dataclass
class ModelArtifact:
    model_type: str
    model_version: str
    feature_names: list[str]
    imputer: list[float]
    mean: list[float]
    scale: list[float]
    weights: list[float]
    bias: float
    calibration_a: float = 1.0
    calibration_b: float = 0.0
    threshold: float = 0.5
    metadata: dict[str, Any] = field(default_factory=dict)
    # Optional exported tree ensembles (Isolation Forest / LightGBM) stored as
    # plain JSON so inference stays pure-Python and dependency-free.
    trees: list[dict[str, Any]] = field(default_factory=list)
    tree_kind: str | None = None
    base_score: float = 0.0
    forest_normalizer: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def save(self, path: str | Path) -> Path:
        output = Path(path)
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(
            json.dumps(self.to_dict(), indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        return output

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "ModelArtifact":
        feature_names = list(payload["feature_names"])
        size = len(feature_names)
        for key in ("imputer", "mean", "scale", "weights"):
            if key not in payload or len(payload[key]) != size:
                raise ValueError(
                    f"model artifact field {key!r} must match feature count {size}"
                )
        trees = payload.get("trees") or []
        if not isinstance(trees, list):
            raise ValueError("model artifact field 'trees' must be a list")
        return cls(
            model_type=str(payload.get("model_type", "logistic")),
            model_version=str(payload.get("model_version", "unknown")),
            feature_names=feature_names,
            imputer=[float(v) for v in payload["imputer"]],
            mean=[float(v) for v in payload["mean"]],
            scale=[float(v) for v in payload["scale"]],
            weights=[float(v) for v in payload["weights"]],
            bias=float(payload.get("bias", 0.0)),
            calibration_a=float(payload.get("calibration_a", 1.0)),
            calibration_b=float(payload.get("calibration_b", 0.0)),
            threshold=float(payload.get("threshold", 0.5)),
            metadata=dict(payload.get("metadata") or {}),
            trees=list(trees),
            tree_kind=payload.get("tree_kind"),
            base_score=float(payload.get("base_score", 0.0)),
            forest_normalizer=float(payload.get("forest_normalizer", 0.0)),
        )


def load_artifact(path: str | Path) -> ModelArtifact:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    return ModelArtifact.from_dict(payload)


def _sample_mapping(sample: Any) -> dict[str, Any]:
    if isinstance(sample, dict):
        nested = sample.get("features")
        if isinstance(nested, dict):
            return nested
        return sample
    if hasattr(sample, "get"):
        try:
            value = sample.get("features")
            if isinstance(value, dict):
                return value
        except Exception:
            pass
    if hasattr(sample, "to_dict"):
        try:
            data = sample.to_dict()
            if isinstance(data, dict):
                return data.get("features") if isinstance(data.get("features"), dict) else data
        except Exception:
            pass
    return {}


def _design_row(artifact: ModelArtifact, sample: Any) -> list[float]:
    mapping = _sample_mapping(sample)
    row: list[float] = []
    for index, name in enumerate(artifact.feature_names):
        fallback = artifact.imputer[index]
        row.append(_safe_float(mapping.get(name), fallback))
    return row


def _forest_raw_score(artifact: ModelArtifact, row: list[float]) -> float:
    """Pure-Python Isolation Forest anomaly score in (0, 1]; higher = rarer."""
    if not artifact.trees:
        raise ValueError("isolation_forest artifact has no exported trees")
    paths: list[float] = []
    for tree in artifact.trees:
        features = tree.get("feature", [])
        thresholds = tree.get("threshold", [])
        left = tree.get("left", [])
        right = tree.get("right", [])
        samples = tree.get("n_samples", [])
        if not features or not left:
            continue
        node = 0
        depth = 0
        max_steps = len(features) + 1
        for _ in range(max_steps):
            child_left = int(left[node])
            if child_left < 0:
                leaf_samples = float(samples[node]) if node < len(samples) else 1.0
                paths.append(depth + average_path_length(leaf_samples))
                break
            feature_index = int(features[node])
            threshold = float(thresholds[node])
            value = row[feature_index] if 0 <= feature_index < len(row) else artifact.imputer[feature_index] if 0 <= feature_index < len(artifact.imputer) else 0.0
            if value <= threshold:
                node = child_left
            else:
                node = int(right[node])
            depth += 1
        else:
            paths.append(float(depth))
    if not paths:
        raise ValueError("isolation_forest artifact trees produced no paths")
    mean_path = sum(paths) / len(paths)
    if artifact.forest_normalizer > 0:
        denominator = artifact.forest_normalizer
    else:
        max_samples = 0.0
        for tree in artifact.trees:
            samples = tree.get("n_samples") or []
            if samples:
                max_samples = max(max_samples, max(float(value) for value in samples))
        denominator = average_path_length(max_samples)
    if denominator <= 0:
        return 0.5
    score = 2.0 ** (-mean_path / denominator)
    return min(max(score, 0.0), 1.0)


def _gbdt_raw_logit(artifact: ModelArtifact, row: list[float]) -> float:
    total = float(artifact.base_score)
    for tree in artifact.trees:
        features = tree.get("feature", [])
        thresholds = tree.get("threshold", [])
        left = tree.get("left", [])
        right = tree.get("right", [])
        values = tree.get("value", [])
        if not features or not left:
            continue
        node = 0
        max_steps = len(features) + 1
        for _ in range(max_steps):
            child_left = int(left[node])
            if child_left < 0:
                total += float(values[node]) if node < len(values) else 0.0
                break
            feature_index = int(features[node])
            threshold = float(thresholds[node])
            value = row[feature_index] if 0 <= feature_index < len(row) else 0.0
            if value <= threshold:
                node = child_left
            else:
                node = int(right[node])
    return total


def predict_logit(artifact: ModelArtifact, sample: Any) -> float:
    row = _design_row(artifact, sample)
    if artifact.tree_kind == "isolation_forest" or artifact.model_type == "isolation_forest":
        return _logit(_forest_raw_score(artifact, row))
    if artifact.tree_kind == "gbdt" or artifact.model_type == "lightgbm":
        return _gbdt_raw_logit(artifact, row)
    standardized = [
        (value - artifact.mean[index]) / (artifact.scale[index] or 1.0)
        for index, value in enumerate(row)
    ]
    return artifact.bias + sum(
        weight * value for weight, value in zip(artifact.weights, standardized)
    )


def predict_proba(artifact: ModelArtifact, sample: Any) -> float:
    if artifact.model_type == "isolation_forest" or artifact.tree_kind == "isolation_forest":
        raw_score = _forest_raw_score(artifact, _design_row(artifact, sample))
        if artifact.metadata.get("calibrated"):
            calibrated_logit = artifact.calibration_a * _logit(raw_score) + artifact.calibration_b
            return sigmoid(calibrated_logit)
        return raw_score
    raw_logit = predict_logit(artifact, sample)
    calibrated_logit = artifact.calibration_a * raw_logit + artifact.calibration_b
    return sigmoid(calibrated_logit)


def score_feature_snapshot(artifact: ModelArtifact, snapshot: dict[str, Any]) -> dict[str, Any]:
    probability = predict_proba(artifact, snapshot)
    return {
        "model_version": artifact.model_version,
        "model_type": artifact.model_type,
        "score": round(probability, 6),
        "threshold": artifact.threshold,
        "label": int(probability >= artifact.threshold),
        "confidence_semantics": (
            "calibrated_model_probability" if artifact.metadata.get("calibrated")
            else "model_score_uncalibrated"
        ),
    }
