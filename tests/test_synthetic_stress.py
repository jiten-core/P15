from __future__ import annotations

import json

from diodeguard.schema import THREAT_CLASSES, normalize_event
from diodeguard.stress import run_stress_benchmark
from diodeguard.synthetic import (
    generate_feature_dataset,
    generate_traffic_lines,
    iter_traffic_events,
    write_feature_dataset,
    write_traffic_jsonl,
)


def test_synthetic_traffic_is_deterministic_bounded_and_valid():
    lines = generate_traffic_lines(300, seed=7)
    assert len(lines) == 300
    assert lines == generate_traffic_lines(300, seed=7)
    events = [json.loads(line) for line in lines]
    epochs = [normalize_event(event).epoch for event in events]
    assert epochs == sorted(epochs)
    assert all("payload" not in event for event in events)
    # Every generated event normalizes with the core schema.
    normalized = [normalize_event(event) for event in events[:50]]
    assert all(event.timestamp.endswith("Z") for event in normalized)

    small = list(iter_traffic_events(17, seed=3))
    assert len(small) == 17
    assert generate_traffic_lines(17, seed=3) == [
        json.dumps(event, separators=(",", ":")) for event in small
    ]


def test_synthetic_feature_dataset_covers_all_classes_and_splits_by_class():
    records = generate_feature_dataset(12, seed=11)
    assert len(records) == 12 * (1 + len(THREAT_CLASSES))
    assert records == generate_feature_dataset(12, seed=11)
    classes = {record["threat_class"] for record in records}
    assert classes == {"benign", *THREAT_CLASSES}
    timestamps = [record["timestamp"] for record in records]
    assert timestamps == sorted(timestamps)
    # Time-ordered validation tail contains every class.
    tail = records[int(len(records) * 0.7):]
    assert {record["threat_class"] for record in tail} == classes
    assert all(record["label"] == (0 if record["threat_class"] == "benign" else 1) for record in records)
    assert all(isinstance(record["features"], dict) for record in records)
    assert all("payload" not in record["features"] for record in records)


def test_synthetic_writers_and_stress_benchmark(tmp_path):
    traffic_path = write_traffic_jsonl(tmp_path / "traffic.jsonl", 40, seed=2)
    assert len(traffic_path.read_text(encoding="utf-8").splitlines()) == 40
    feature_path = write_feature_dataset(tmp_path / "features.jsonl", 4, seed=2)
    lines = feature_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 4 * (1 + len(THREAT_CLASSES))
    assert json.loads(lines[0])["features"]

    report = run_stress_benchmark(256, buffer_capacity=16, seed=5)
    overload = report["overload"]
    assert overload["after_push"]["buffered"] <= 16
    assert overload["after_push"]["dropped"] == overload["after_push"]["offered"] - 16
    assert overload["after_push"]["degraded"] is True
    assert overload["after_drain"]["queue_depth"] == 0
    assert overload["after_drain"]["processed"] == 16
    bounded = report["bounded_state"]
    assert bounded["within_limits"] is True
    assert bounded["tracked"]["events"] <= bounded["limits"]["max_events"]
    assert report["processing"]["events"] == 256
    assert report["processing"]["peak_memory_kb"] > 0
    assert report["synthetic"] is True
    assert "not a production" in report["note"]
