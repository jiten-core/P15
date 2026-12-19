from __future__ import annotations

import json

import pytest

from diodeguard.adapters import JSONLAdapter
from diodeguard.models import (
    ModelArtifact,
    average_precision,
    evaluate_predictions,
    fit_platt,
    load_artifact,
    predict_proba,
    score_feature_snapshot,
    train_classifier,
)
from diodeguard.models.export import (
    export_feature_file,
    export_feature_records,
    flatten_feature_snapshot,
)
from diodeguard.models.inference import predict_logit


def synthetic_records(prefix: str = "t"):
    records = []
    for i in range(40):
        positive = i % 2 == 0
        records.append({
            "timestamp": f"2026-01-01T00:{i:02d}:00Z",
            "flow_id": f"{prefix}-{i}",
            "label": 1 if positive else 0,
            "features": {
                "dns_query_length": 60.0 if positive else 12.0,
                "dns_query_entropy": 4.6 if positive else 2.4,
            },
        })
    return records


def test_train_predict_calibrate_and_roundtrip(tmp_path):
    artifact = train_classifier(
        synthetic_records(),
        feature_names=["dns_query_length", "dns_query_entropy"],
        epochs=300,
        learning_rate=0.3,
        calibrate=True,
        model_version="test-logistic-v1",
    )
    assert artifact.model_type == "logistic"
    assert artifact.model_version == "test-logistic-v1"
    assert artifact.feature_names == ["dns_query_length", "dns_query_entropy"]
    assert artifact.metadata["train_samples"] + artifact.metadata["validation_samples"] == 40
    metrics = artifact.metadata["validation_metrics"]
    for key in ("precision", "recall", "f1", "pr_auc", "false_positives_per_hour"):
        assert key in metrics
    assert metrics["recall"] >= 0.8

    positive = {"features": {"dns_query_length": 65.0, "dns_query_entropy": 4.8}}
    negative = {"features": {"dns_query_length": 10.0, "dns_query_entropy": 2.1}}
    pos_score = predict_proba(artifact, positive)
    neg_score = predict_proba(artifact, negative)
    assert 0.0 <= neg_score < pos_score <= 1.0
    assert predict_logit(artifact, positive) > predict_logit(artifact, negative)
    scored = score_feature_snapshot(artifact, {"dns_query_length": 65.0, "dns_query_entropy": 4.8})
    assert set(scored) >= {"model_version", "score", "threshold", "label", "confidence_semantics"}
    assert scored["label"] == 1
    assert scored["confidence_semantics"] == "calibrated_model_probability"
    uncalibrated = train_classifier(
        synthetic_records(), feature_names=["dns_query_length", "dns_query_entropy"],
        epochs=100, calibrate=False, threshold=0.99,
    )
    assert uncalibrated.metadata["calibrated"] is False
    uncalibrated_score = score_feature_snapshot(
        uncalibrated, {"dns_query_length": 65.0, "dns_query_entropy": 4.8}
    )
    assert uncalibrated_score["confidence_semantics"] == "model_score_uncalibrated"

    path = artifact.save(tmp_path / "model.json")
    loaded = load_artifact(path)
    assert loaded.to_dict() == artifact.to_dict()
    assert abs(predict_proba(loaded, positive) - pos_score) < 1e-9
    with pytest.raises(ValueError):
        ModelArtifact.from_dict({**artifact.to_dict(), "weights": [1.0]})


def test_train_classifier_flat_records_without_explicit_features():
    records = []
    for i in range(20):
        positive = i % 2 == 0
        records.append({
            "timestamp": f"2026-01-01T00:{i:02d}:00Z",
            "flow_id": f"flat-{i}",
            "label": 1 if positive else 0,
            "query_length": 70.0 if positive else 10.0,
            "entropy": 4.5 if positive else 2.0,
            "scenario_id": "synthetic",
        })
    artifact = train_classifier(records, epochs=200)
    assert artifact.feature_names == ["entropy", "query_length"]
    assert predict_proba(artifact, {"entropy": 4.6, "query_length": 75}) > 0.5
    imputed = {
        "entropy": artifact.imputer[0],
        "query_length": artifact.imputer[1],
    }
    assert predict_proba(artifact, {}) == predict_proba(artifact, imputed)


def test_train_classifier_validation_and_optional_models():
    with pytest.raises(ValueError):
        train_classifier([])
    with pytest.raises(ValueError):
        train_classifier([{"label": 1}, {"label": 0}])
    with pytest.raises(ImportError):
        train_classifier(synthetic_records(), model_type="lightgbm")
    with pytest.raises(ValueError):
        train_classifier(synthetic_records(), model_type="bogus")


def test_evaluation_metrics_precision_recall_ap_fpr_and_delay():
    y_true = [1, 1, 0, 0, 0]
    scores = [0.9, 0.8, 0.7, 0.2, 0.1]
    metrics = evaluate_predictions(
        y_true, scores, threshold=0.5,
        timestamps=[0, 0, 0, 0, 3600],
        detected_timestamps=[10, 15, 0, None, None],
    )
    assert metrics["tp"] == 2
    assert metrics["fp"] == 1
    assert metrics["tn"] == 2
    assert metrics["fn"] == 0
    assert metrics["precision"] == pytest.approx(2 / 3, abs=1e-6)
    assert metrics["recall"] == 1.0
    assert metrics["f1"] == pytest.approx(0.8, abs=1e-6)
    assert metrics["pr_auc"] > 0.8
    assert metrics["false_positives_per_hour"] is not None
    assert metrics["mean_detection_delay_s"] == pytest.approx(12.5)
    assert average_precision([0, 0], [0.1, 0.2]) == 0.0
    assert average_precision([1, 1], [0.9, 0.8]) == 1.0
    assert average_precision([1, 0], [0.9, 0.1]) == 1.0
    with pytest.raises(ValueError):
        evaluate_predictions([1, 0], [0.9])


def test_fit_platt_identity_for_single_class_and_bounds():
    assert fit_platt([0.1, 0.2], [1, 1]) == (1.0, 0.0)
    a, b = fit_platt([-2.0, -1.0, 1.0, 2.0], [0, 0, 1, 1])
    assert a > 0
    assert isinstance(b, float)


def test_flatten_feature_snapshot_preserves_missing_and_flattens_windows():
    flat = flatten_feature_snapshot({
        "out_in_byte_ratio": None,
        "large_flow_count": 2,
        "destination_novel": True,
        "missing_fields": ["packets"],
        "window_first_epoch": 123.0,
        "src_ip": "198.51.100.1",
        "tls_version": "TLS1.3",
        "ddos_windows": {
            "1s": {"flows": 3, "packets_per_sec": None},
            "10s": {"flows": 12},
        },
    })
    assert flat["out_in_byte_ratio"] is None
    assert flat["large_flow_count"] == 2.0
    assert flat["destination_novel"] == 1.0
    assert flat["ddos_windows.1s.flows"] == 3.0
    assert flat["ddos_windows.1s.packets_per_sec"] is None
    assert flat["ddos_windows.10s.flows"] == 12.0
    assert "missing_fields" not in flat
    assert "window_first_epoch" not in flat
    assert "src_ip" not in flat
    assert "tls_version" not in flat


def _labeled_events():
    events = []
    for i in range(12):
        positive = i % 2 == 1
        event = {
            "timestamp": f"2026-01-01T00:{i:02d}:00Z",
            "flow_id": f"export-{i}",
            "label": 1 if positive else 0,
            "threat_class": "data_exfiltration" if positive else "benign",
            "scenario_id": "export-test",
            "src_ip": "198.51.100.80",
            "dst_ip": "203.0.113.80",
            "dst_port": 443,
            "protocol": "TCP",
            "bytes_out": 200000 if positive else 500,
            "packets": 10,
        }
        if i % 3 != 0:
            event["bytes_in"] = 100 if positive else 500
        events.append(event)
    return events


def test_export_feature_records_and_file_are_model_ready(tmp_path):
    lines = [json.dumps(event) for event in _labeled_events()]
    adapter = JSONLAdapter(lines, source_id="export-test")
    records = list(export_feature_records(adapter, source_id="export-test"))
    assert len(records) == 12
    first = records[0]
    assert first["label"] == 0
    assert first["source_id"] == "export-test"
    assert first["scenario_id"] == "export-test"
    assert "features" in first
    assert first["features"]["out_in_byte_ratio"] is None  # bytes_in absent
    assert first["features"]["large_flow_count"] == 0.0
    assert "src_ip" not in first["features"]
    assert "missing_fields" not in first["features"]
    assert "payload" not in first
    assert any(key.startswith("exfil_by_window.") for key in first["features"])
    assert all(record["label"] in (0, 1) for record in records)

    # Exported records feed the training path directly.
    artifact = train_classifier(
        records,
        feature_names=["out_in_byte_ratio", "large_flow_count"],
        epochs=150,
        model_version="export-smoke-v1",
    )
    assert artifact.model_version == "export-smoke-v1"
    assert artifact.metadata["samples"] == 12

    source = tmp_path / "labeled.jsonl"
    source.write_text("\n".join(lines) + "\n", encoding="utf-8")
    output = tmp_path / "features.jsonl"
    summary = export_feature_file(source, output, source_id="export-test")
    assert summary["records"] == 12
    assert summary["feature_columns"] > 10
    exported_lines = output.read_text(encoding="utf-8").splitlines()
    assert len(exported_lines) == 12
    parsed = [json.loads(line) for line in exported_lines]
    assert parsed[1]["label"] == 1
    assert parsed[1]["features"]["large_flow_count"] == 1.0
