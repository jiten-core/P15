from __future__ import annotations

import importlib.util

import pytest

from diodeguard.models import (
    ModelArtifact,
    ModelBundle,
    available_model_types,
    average_path_length,
    build_evaluation_report,
    predict_proba,
    score_feature_snapshot,
    train_classifier,
    train_per_class_bundle,
)
from diodeguard.models.inference import load_artifact
from diodeguard.schema import THREAT_CLASSES
from diodeguard.synthetic import generate_feature_dataset


def test_optional_dependencies_raise_clear_import_errors_when_absent():
    records = generate_feature_dataset(2, seed=1)
    if importlib.util.find_spec("sklearn") is None:
        with pytest.raises(ImportError, match="scikit-learn"):
            train_classifier(records, model_type="isolation_forest")
        with pytest.raises(ImportError, match="scikit-learn"):
            train_classifier(records, model_type="sklearn")
    if importlib.util.find_spec("lightgbm") is None:
        with pytest.raises(ImportError, match="lightgbm"):
            train_classifier(records, model_type="lightgbm")
    assert "logistic" in available_model_types()


def test_exported_gbdt_tree_artifact_scores_without_optional_dependency(tmp_path):
    artifact = ModelArtifact(
        model_type="lightgbm",
        model_version="gbdt-test-v1",
        feature_names=["a", "b"],
        imputer=[0.0, 0.0],
        mean=[0.0, 0.0],
        scale=[1.0, 1.0],
        weights=[0.0, 0.0],
        bias=0.0,
        calibration_a=1.0,
        calibration_b=0.0,
        threshold=0.5,
        metadata={"calibrated": True},
        trees=[{
            "feature": [0, -1, -1],
            "threshold": [10.0, 0.0, 0.0],
            "left": [1, -1, -1],
            "right": [2, -1, -1],
            "value": [0.0, 1.5, -1.0],
        }],
        tree_kind="gbdt",
        base_score=0.5,
    )
    low = predict_proba(artifact, {"a": 5.0, "b": 0.0})
    high = predict_proba(artifact, {"a": 20.0, "b": 0.0})
    assert low > 0.8
    assert high < 0.5
    assert low > high
    scored = score_feature_snapshot(artifact, {"a": 5.0})
    assert scored["model_type"] == "lightgbm"
    assert scored["label"] == 1
    assert scored["confidence_semantics"] == "calibrated_model_probability"
    # Missing feature values impute from the stored imputer rather than crashing.
    assert 0.0 <= predict_proba(artifact, {}) <= 1.0
    path = artifact.save(tmp_path / "gbdt.json")
    loaded = load_artifact(path)
    assert loaded.to_dict() == artifact.to_dict()
    assert abs(predict_proba(loaded, {"a": 5.0}) - low) < 1e-12


def test_exported_isolation_forest_artifact_path_length_scoring(tmp_path):
    # Root splits feature 0 at 0.5: left leaf has 1 sample (isolated -> higher
    # anomaly score), right leaf has 9 samples (lower anomaly score).
    normalizer = average_path_length(10)
    artifact = ModelArtifact(
        model_type="isolation_forest",
        model_version="if-test-v1",
        feature_names=["a"],
        imputer=[0.5],
        mean=[0.0],
        scale=[1.0],
        weights=[0.0],
        bias=0.0,
        threshold=0.6,
        metadata={"calibrated": False},
        trees=[{
            "feature": [0, -1, -1],
            "threshold": [0.5, 0.0, 0.0],
            "left": [1, -1, -1],
            "right": [2, -1, -1],
            "n_samples": [10.0, 1.0, 9.0],
        }],
        tree_kind="isolation_forest",
        forest_normalizer=normalizer,
    )
    anomaly = predict_proba(artifact, {"a": 0.1})
    typical = predict_proba(artifact, {"a": 0.9})
    assert 0.7 <= anomaly <= 0.95
    assert 0.3 <= typical <= 0.55
    assert anomaly > typical
    assert score_feature_snapshot(artifact, {"a": 0.1})["label"] == 1
    assert score_feature_snapshot(artifact, {"a": 0.9})["label"] == 0
    assert score_feature_snapshot(artifact, {"a": 0.9})["confidence_semantics"] == "model_score_uncalibrated"
    path = artifact.save(tmp_path / "forest.json")
    loaded = load_artifact(path)
    assert abs(predict_proba(loaded, {"a": 0.1}) - anomaly) < 1e-12
    empty = ModelArtifact.from_dict({**artifact.to_dict(), "trees": []})
    with pytest.raises(ValueError):
        predict_proba(empty, {"a": 0.1})


def test_per_class_bundle_training_evaluation_prediction_and_roundtrip(tmp_path):
    records = generate_feature_dataset(18, seed=5)
    bundle = train_per_class_bundle(
        records,
        model_type="auto",
        epochs=40,
        model_version_prefix="test",
    )
    assert set(bundle.models) == set(THREAT_CLASSES)
    assert bundle.feature_names
    assert bundle.metadata["samples"] == len(records)
    for threat_class in THREAT_CLASSES:
        class_meta = bundle.metadata["class_models"][threat_class]
        assert class_meta["selected_model_type"] in ("logistic", "isolation_forest", "lightgbm")
        assert "validation_metrics" in class_meta
        assert class_meta["candidates"]
        assert bundle.models[threat_class].feature_names == bundle.feature_names

    benign_sample = records[0]["features"] if records[0]["threat_class"] == "benign" else {
        "window_event_count": 2, "unique_sources": 2, "source_entropy": 0.5,
    }
    predictions = bundle.predict(benign_sample)
    assert set(predictions) == set(THREAT_CLASSES)
    for entry in predictions.values():
        assert set(entry) >= {"model_version", "model_type", "score", "threshold", "label"}

    exfil_sample = {
        "out_in_byte_ratio": 60.0,
        "sustained_bytes_out": 900000.0,
        "sustained_out_in_ratio": 55.0,
        "large_flow_count": 8,
        "baseline_deviation": 9.5,
    }
    exfil_prediction = bundle.predict(exfil_sample)["data_exfiltration"]
    assert exfil_prediction["score"] > 0.5
    top = bundle.top_threat(exfil_sample)
    assert top is not None and top["threat_class"] == "data_exfiltration"

    report = build_evaluation_report(bundle)
    assert report["report_type"] == "per_class_validation_evaluation"
    assert set(report["classes"]) == set(THREAT_CLASSES)
    assert set(report["macro_average"]) >= {"precision", "recall", "f1", "pr_auc"}
    assert "not production accuracy" in report["disclosure"]
    for cls in ("data_exfiltration", "dga_dns_tunnelling"):
        metrics = report["classes"][cls]["validation_metrics"]
        assert metrics["samples"] > 0
        assert metrics["pr_auc"] >= 0.5

    output = bundle.save(tmp_path / "bundle")
    loaded = ModelBundle.load(output)
    assert set(loaded.models) == set(THREAT_CLASSES)
    assert loaded.feature_names == bundle.feature_names
    assert loaded.metadata["samples"] == bundle.metadata["samples"]
    reloaded_score = loaded.predict(exfil_sample)["data_exfiltration"]["score"]
    assert reloaded_score == pytest.approx(exfil_prediction["score"], abs=1e-9)

    with pytest.raises(ValueError):
        train_per_class_bundle([{"features": {"a": 1}, "label": 1}])
    with pytest.raises(ValueError):
        train_per_class_bundle([])
