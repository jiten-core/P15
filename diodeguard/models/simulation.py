from __future__ import annotations

from collections import Counter
from itertools import islice
from pathlib import Path
from typing import Any

from ..adapters import create_adapter, detect_adapter_format
from ..schema import THREAT_CLASSES
from ..synthetic import generate_feature_dataset
from .bundle import ModelBundle, build_evaluation_report, train_per_class_bundle
from .export import export_feature_records

SYNTHETIC_DISCLOSURE = (
    "Synthetic simulation only: the model is trained and validated on generated "
    "fixture features, and scoring demonstrates the pipeline mechanics. These "
    "metrics and predictions are not production accuracy, not calibrated against "
    "real traffic, and never alter the deterministic heuristic alerts."
)


def train_synthetic_bundle(
    *,
    samples_per_class: int = 60,
    seed: int = 1337,
    epochs: int = 200,
    train_fraction: float = 0.7,
    calibrate: bool = True,
    model_type: str = "auto",
    n_estimators: int = 80,
) -> ModelBundle:
    """Train a per-class bundle on the deterministic synthetic feature fixture."""
    records = generate_feature_dataset(samples_per_class, seed=seed)
    return train_per_class_bundle(
        records,
        model_type=model_type,
        train_fraction=train_fraction,
        calibrate=calibrate,
        model_version_prefix="sim",
        epochs=epochs,
        n_estimators=n_estimators,
    )


def score_bundle_records(
    bundle: ModelBundle,
    records: list[dict[str, Any]],
) -> dict[str, Any]:
    """Score model-ready exported feature records with a per-class bundle.

    Returns per-record predictions plus aggregate counts. The bundle is an
    optional advisory simulation path; it is never part of heuristic alerting.
    """
    predictions: list[dict[str, Any]] = []
    top_counts: Counter[str] = Counter()
    trigger_counts: Counter[str] = Counter({cls: 0 for cls in THREAT_CLASSES})
    score_totals: dict[str, float] = {cls: 0.0 for cls in THREAT_CLASSES}
    thresholds = {
        threat_class: float(artifact.threshold)
        for threat_class, artifact in bundle.models.items()
    }
    semantics: set[str] = set()
    feature_count = max(1, len(bundle.feature_names))

    for record in records:
        features = record.get("features")
        if not isinstance(features, dict):
            features = {
                key: value for key, value in record.items()
                if key not in ("timestamp", "flow_id", "source_id", "event_type", "missing_fields")
            }
        scored = bundle.predict(features)
        scores = {
            threat_class: round(float(entry.get("score", 0.0)), 6)
            for threat_class, entry in scored.items()
        }
        predicted_classes = sorted(
            (
                threat_class
                for threat_class, entry in scored.items()
                if int(entry.get("label", 0)) == 1
            ),
            key=lambda cls: scores.get(cls, 0.0),
            reverse=True,
        )
        for threat_class, score in scores.items():
            score_totals[threat_class] = score_totals.get(threat_class, 0.0) + score
            if int(scored[threat_class].get("label", 0)) == 1:
                trigger_counts[threat_class] += 1
            if scored[threat_class].get("confidence_semantics"):
                semantics.add(str(scored[threat_class]["confidence_semantics"]))
        if predicted_classes:
            top_class = predicted_classes[0]
            top_score = scores[top_class]
        else:
            top_class = "benign"
            top_score = 0.0
        top_counts[top_class] += 1
        matched = sum(
            1 for name in bundle.feature_names
            if isinstance(features.get(name), (int, float))
            and not isinstance(features.get(name), bool)
        )
        predictions.append({
            "timestamp": record.get("timestamp"),
            "flow_id": record.get("flow_id"),
            "src_ip": record.get("src_ip"),
            "dst_ip": record.get("dst_ip"),
            "event_type": record.get("event_type"),
            "top_class": top_class,
            "top_score": round(float(top_score), 6),
            "flagged": bool(predicted_classes),
            "predicted_classes": predicted_classes,
            "scores": scores,
            "feature_coverage": round(matched / feature_count, 4),
        })

    record_count = len(predictions)
    return {
        "records_scored": record_count,
        "records_flagged": sum(1 for item in predictions if item["flagged"]),
        "top_class_counts": dict(sorted(top_counts.items())),
        "class_trigger_counts": dict(sorted(trigger_counts.items())),
        "class_mean_scores": {
            threat_class: round(total / record_count, 6) if record_count else 0.0
            for threat_class, total in sorted(score_totals.items())
        },
        "thresholds": thresholds,
        "confidence_semantics": (
            next(iter(semantics)) if len(semantics) == 1
            else "mixed_model_score_semantics" if semantics
            else "unavailable"
        ),
        "predictions": predictions,
        "disclosure": (
            "Bundle scores are model outputs for the supplied feature snapshots; "
            "they are advisory simulation results and do not change heuristic alerts."
        ),
    }


def run_ml_simulation(
    input_path: str | Path,
    *,
    input_format: str = "auto",
    source_id: str | None = None,
    samples_per_class: int = 60,
    seed: int = 1337,
    epochs: int = 200,
    train_fraction: float = 0.7,
    calibrate: bool = True,
    model_type: str = "auto",
    n_estimators: int = 80,
    max_records: int | None = 500,
) -> dict[str, Any]:
    """Train on synthetic features and score a local passive input fixture."""
    bundle = train_synthetic_bundle(
        samples_per_class=samples_per_class,
        seed=seed,
        epochs=epochs,
        train_fraction=train_fraction,
        calibrate=calibrate,
        model_type=model_type,
        n_estimators=n_estimators,
    )
    path = Path(input_path)
    resolved_format = (
        detect_adapter_format(path)
        if (input_format or "auto").lower() == "auto"
        else input_format.lower()
    )
    adapter = create_adapter(path, format=input_format, source_id=source_id)
    stream = export_feature_records(adapter, source_id=source_id)
    if max_records is not None and int(max_records) > 0:
        stream = islice(stream, int(max_records))
    records = list(stream)
    scoring = score_bundle_records(bundle, records)
    scoring.update({
        "input_path": str(path),
        "input_format": resolved_format,
        "adapter_parse_errors": int(getattr(adapter, "parse_errors", 0) or 0),
        "max_records": max_records,
    })
    training = build_evaluation_report(bundle)
    training["dataset_source"] = (
        f"synthetic:samples_per_class={samples_per_class},seed={seed}"
    )
    training["evaluation_scope"] = "synthetic fixture time-ordered validation split"
    return {
        "report_type": "synthetic_ml_simulation",
        "production_accuracy_claim": False,
        "disclosure": SYNTHETIC_DISCLOSURE,
        "training": training,
        "scoring": scoring,
    }
