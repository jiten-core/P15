from __future__ import annotations

from pathlib import Path

import pytest

from dashboard.logic import (
    ReplayController,
    beacon_points,
    class_counts,
    count_by_field,
    directional_bytes_points,
    dns_points,
    fanout_points,
    filter_alerts,
    parse_alert_epoch,
    rate_series,
    severity_counts,
    timeline_points,
)

ROOT = Path(__file__).resolve().parents[1]
DEMO_PATH = ROOT / "data" / "demo_flows.jsonl"


def test_replay_controller_steps_incrementally_and_resets():
    controller = ReplayController(DEMO_PATH, source_id="dashboard-test")
    assert controller.total_events == 64
    assert controller.finished is False
    first = controller.step(1)
    assert controller.index == 1
    assert isinstance(first, list)
    assert len(controller.history) == 1
    assert controller.history[0]["flow_id"] == "ddos-001"
    controller.step(63)
    assert controller.finished is True
    assert len(controller.history) == 64
    metrics = controller.metrics()
    assert metrics["mode"] == "replay"
    assert metrics["source_id"] == "dashboard-test"
    assert metrics["processed_fixture_events"] == 64
    assert metrics["total_fixture_events"] == 64
    assert metrics["pending_events"] == 0
    assert metrics["progress"] == 1.0
    assert metrics["events_per_second"] > 0
    assert len(controller.alerts) >= 6
    classes = {alert["threat_class"] for alert in controller.alerts}
    assert len(classes) == 6

    alerts_before = list(controller.alerts)
    controller.reset()
    assert controller.index == 0
    assert controller.alerts == []
    assert len(controller.history) == 0
    assert controller.finished is False
    controller.step(64)
    assert [a["flow_id"] for a in controller.alerts] == [a["flow_id"] for a in alerts_before]


def test_replay_controller_sleeper_and_missing_fixture(tmp_path):
    controller = ReplayController(DEMO_PATH)
    delays = []
    controller.step(2, sleeper=delays.append, delay_seconds=0.1)
    assert delays == [0.1, 0.1]
    with pytest.raises(ValueError):
        ReplayController(DEMO_PATH).step(-1)
    missing = ReplayController(tmp_path / "missing.jsonl")
    assert missing.total_events == 0
    assert missing.finished is True
    assert missing.fixture_errors == 1
    assert missing.step(5) == []
    assert missing.metrics()["progress"] == 0.0


def sample_alerts():
    return [
        {
            "timestamp": "2026-01-01T00:00:10Z", "flow_id": "f1",
            "threat_class": "ddos", "severity": "high", "confidence": 0.9,
            "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1",
            "detector_id": "ddos.rolling_window", "explanation": "burst",
            "deduplication_key": "k1",
        },
        {
            "timestamp": "2026-01-01T00:01:10Z", "flow_id": "f2",
            "threat_class": "c2_beaconing", "severity": "medium", "confidence": 0.7,
            "src_ip": "198.51.100.2", "dst_ip": "203.0.113.2",
            "detector_id": "c2.beacon_periodicity", "explanation": "regular",
            "deduplication_key": "k2",
        },
        {
            "timestamp": "2026-01-01T00:06:10Z", "flow_id": "f3",
            "threat_class": "data_exfiltration", "severity": "critical", "confidence": 0.95,
            "src_ip": "198.51.100.3", "dst_ip": "203.0.113.3",
            "detector_id": "exfil.directional_ratio", "explanation": "outbound ratio",
            "deduplication_key": "k3",
        },
    ]


def test_filters_counts_timeline_and_series():
    alerts = sample_alerts()
    assert len(filter_alerts(alerts)) == 3
    assert [a["flow_id"] for a in filter_alerts(alerts, threat_classes=["ddos"])] == ["f1"]
    assert [a["flow_id"] for a in filter_alerts(alerts, severities=["medium", "critical"])] == ["f2", "f3"]
    assert [a["flow_id"] for a in filter_alerts(alerts, min_confidence=0.9)] == ["f1", "f3"]
    assert [a["flow_id"] for a in filter_alerts(alerts, max_confidence=0.8)] == ["f2"]
    epoch = parse_alert_epoch("2026-01-01T00:01:10Z")
    assert epoch is not None
    assert [a["flow_id"] for a in filter_alerts(alerts, start_epoch=epoch)] == ["f2", "f3"]
    assert [a["flow_id"] for a in filter_alerts(alerts, end_epoch=epoch)] == ["f1", "f2"]
    assert [a["flow_id"] for a in filter_alerts(alerts, query="OUTBOUND")] == ["f3"]
    assert [a["flow_id"] for a in filter_alerts(alerts, query="198.51.100.2")] == ["f2"]
    assert parse_alert_epoch("bad") is None
    assert filter_alerts(alerts, query="does-not-match") == []
    assert parse_alert_epoch(None) is None
    assert parse_alert_epoch("not-a-time") is None

    assert class_counts(alerts) == {"c2_beaconing": 1, "data_exfiltration": 1, "ddos": 1}
    assert severity_counts(alerts) == {"critical": 1, "high": 1, "medium": 1}
    assert count_by_field(alerts, "flow_id") == {"f1": 1, "f2": 1, "f3": 1}
    points = timeline_points(alerts)
    assert len(points) == 3
    assert points[0]["epoch"] == parse_alert_epoch(alerts[0]["timestamp"])
    assert points[0]["threat_class"] == "ddos"

    history = [
        {"epoch": 0.0, "timestamp": "t0", "flow_id": "a", "dns_query_length": 10,
         "dns_query_entropy": 2.0, "source_host_fanout": 1, "source_port_fanout": 1,
         "pair_interarrival_mean_s": 0.0, "pair_interarrival_cv": 0.0,
         "bytes_out": 100, "bytes_in": 50},
        {"epoch": 1.0, "timestamp": "t1", "flow_id": "b", "dns_query_length": 20,
         "dns_query_entropy": 3.0, "source_host_fanout": 2, "source_port_fanout": 2,
         "pair_interarrival_mean_s": 30.0, "pair_interarrival_cv": 0.0,
         "bytes_out": 200, "bytes_in": 100},
        {"epoch": 6.0, "timestamp": "t6", "flow_id": "c", "dns_query_length": None,
         "dns_query_entropy": None, "source_host_fanout": 1, "source_port_fanout": 1,
         "pair_interarrival_mean_s": 0.0, "pair_interarrival_cv": 0.0,
         "bytes_out": 50, "bytes_in": 25},
    ]
    rates = rate_series(history, bucket_seconds=5.0)
    assert len(rates) == 2
    assert rates[0]["events"] == 2
    assert rates[0]["events_per_second"] == 0.4
    assert len(dns_points(history)) == 2
    assert len(fanout_points(history)) == 3
    assert len(beacon_points(history)) == 1
    assert len(directional_bytes_points(history)) == 3


def test_replay_controller_metrics_history_behavior_series():
    controller = ReplayController(DEMO_PATH)
    controller.step(64)
    history = list(controller.history)
    assert len(rate_series(history)) > 0
    assert len(dns_points(history)) >= 1
    assert len(fanout_points(history)) == 64
    assert len(beacon_points(history)) >= 1
    assert len(directional_bytes_points(history)) == 64
