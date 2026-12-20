from __future__ import annotations

import importlib.util
import json
from pathlib import Path
import sys

from diodeguard.adapters import create_adapter
from diodeguard.models.bundle import ModelBundle
from diodeguard.models.export import export_feature_records
from diodeguard.models.simulation import (
    run_ml_simulation,
    score_bundle_records,
    train_synthetic_bundle,
)
from diodeguard.schema import THREAT_CLASSES

ROOT = Path(__file__).resolve().parents[1]
DEMO_PATH = ROOT / "data" / "demo_flows.jsonl"


def test_synthetic_ml_simulation_report_is_advisory_and_json_serializable():
    report = run_ml_simulation(
        DEMO_PATH,
        samples_per_class=14,
        epochs=40,
        seed=7,
        max_records=20,
    )
    encoded = json.dumps(report, sort_keys=True)
    assert report["report_type"] == "synthetic_ml_simulation"
    assert report["production_accuracy_claim"] is False
    assert "Synthetic simulation only" in report["disclosure"]
    assert "not production accuracy" in report["disclosure"]

    training = report["training"]
    scoring = report["scoring"]
    assert training["samples"] == 14 * 7  # six threat classes plus benign
    assert set(training["classes"]) == set(THREAT_CLASSES)
    assert training["feature_count"] > 30
    assert training["dataset_source"] == "synthetic:samples_per_class=14,seed=7"
    assert "synthetic" in training["evaluation_scope"]

    assert scoring["input_format"] == "jsonl"
    assert scoring["records_scored"] == 20
    assert len(scoring["predictions"]) == 20
    assert sum(scoring["top_class_counts"].values()) == 20
    assert scoring["records_flagged"] == sum(
        1 for prediction in scoring["predictions"] if prediction["flagged"]
    )
    assert sum(scoring["class_trigger_counts"].values()) >= scoring["records_flagged"]
    assert set(scoring["thresholds"]) == set(THREAT_CLASSES)
    for prediction in scoring["predictions"]:
        assert 0.0 <= prediction["top_score"] <= 1.0
        assert 0.0 <= prediction["feature_coverage"] <= 1.0
        assert set(prediction["scores"]) == set(THREAT_CLASSES)
        assert all(0.0 <= score <= 1.0 for score in prediction["scores"].values())
        if prediction["flagged"]:
            assert prediction["top_class"] in prediction["predicted_classes"]
            assert prediction["top_class"] != "benign"
        else:
            assert prediction["top_class"] == "benign"
    assert '"payload"' not in encoded.lower()


def test_score_bundle_records_handles_flat_and_empty_records():
    bundle = train_synthetic_bundle(samples_per_class=10, epochs=30, seed=3)
    empty = score_bundle_records(bundle, [])
    assert empty["records_scored"] == 0
    assert empty["records_flagged"] == 0
    assert empty["top_class_counts"] == {}
    assert all(value == 0.0 for value in empty["class_mean_scores"].values())

    flat = {
        "timestamp": "2026-01-01T00:00:00Z",
        "flow_id": "flat-1",
        "src_ip": "198.51.100.1",
        "dst_ip": "203.0.113.1",
        "dns_query_length": 60.0,
        "dns_query_entropy": 4.5,
    }
    result = score_bundle_records(bundle, [flat])
    assert result["records_scored"] == 1
    prediction = result["predictions"][0]
    assert prediction["flow_id"] == "flat-1"
    assert prediction["src_ip"] == "198.51.100.1"
    assert prediction["dst_ip"] == "203.0.113.1"
    assert set(prediction["scores"]) == set(THREAT_CLASSES)
    assert 0.0 < prediction["feature_coverage"] < 1.0
    assert result["confidence_semantics"] in {
        "calibrated_model_probability",
        "model_score_uncalibrated",
        "mixed_model_score_semantics",
    }


def test_simulate_ml_cli_writes_report(tmp_path, monkeypatch, capsys):
    spec = importlib.util.spec_from_file_location(
        "simulate_ml_script", ROOT / "scripts" / "simulate_ml.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    output = tmp_path / "simulation.json"
    monkeypatch.setattr(sys, "argv", [
        "simulate_ml.py",
        "--input", str(DEMO_PATH),
        "--report", str(output),
        "--samples-per-class", "10",
        "--epochs", "30",
        "--max-records", "8",
    ])
    module.main()
    summary = json.loads(capsys.readouterr().out)
    assert summary["report_type"] == "synthetic_ml_simulation"
    assert summary["records_scored"] == 8
    assert summary["production_accuracy_claim"] is False
    written = json.loads(output.read_text(encoding="utf-8"))
    assert written["production_accuracy_claim"] is False
    assert len(written["scoring"]["predictions"]) == 8


def test_shipped_disk_bundle_loads_and_scores_wire_capture():
    bundle_dir = ROOT / "models_bundle"
    bundle = ModelBundle.load(bundle_dir)
    assert set(bundle.models) == set(THREAT_CLASSES)
    assert len(bundle.feature_names) > 30
    report = json.loads((bundle_dir / "evaluation_report.json").read_text(encoding="utf-8"))
    assert report["production_accuracy_claim"] is False
    assert report["macro_average"]["f1"] >= 0.0

    wire_path = ROOT / "data" / "wire_demo.pcap"
    adapter = create_adapter(wire_path, format="auto", source_id="bundle-test")
    records = list(export_feature_records(adapter, source_id="bundle-test"))
    assert records, "wire capture must export feature snapshots"
    scoring = score_bundle_records(bundle, records)
    assert scoring["records_scored"] == len(records)
    assert set(scoring["thresholds"]) == set(THREAT_CLASSES)
    assert all(0.0 <= p["top_score"] <= 1.0 for p in scoring["predictions"])
