from __future__ import annotations

import json
from pathlib import Path
import sys

from diodeguard.adapters import JSONLAdapter
from diodeguard.alerts import load_alerts
from diodeguard.pipeline import PipelineConfig, StreamPipeline, run_adapter
from diodeguard.schema import THREAT_CLASSES, alert_schema_errors

ROOT = Path(__file__).resolve().parents[1]
DEMO_PATH = ROOT / "data" / "demo_flows.jsonl"


def replay_demo():
    adapter = JSONLAdapter(DEMO_PATH, source_id="replay-test")
    pipeline = StreamPipeline(config=PipelineConfig(source_id="replay-test", suppression_seconds=15.0))
    alerts = list(run_adapter(adapter, pipeline))
    return alerts, pipeline


def test_demo_replay_covers_all_six_classes_with_valid_schema():
    alerts, pipeline = replay_demo()
    assert pipeline.metrics.processed == 64
    assert pipeline.metrics.malformed == 0
    assert pipeline.metrics.degraded is False
    classes = {alert["threat_class"] for alert in alerts}
    assert classes == set(THREAT_CLASSES)
    assert alert_schema_errors(alerts[0]) == []
    for alert in alerts:
        assert alert_schema_errors(alert) == []
        assert 0.0 <= alert["confidence"] <= 1.0
        assert alert["source_id"] == "replay-test"
        assert alert["deduplication_key"]
        assert "payload" not in alert["evidence_features"]


def test_demo_replay_is_deterministic_and_evidence_stable():
    first, _ = replay_demo()
    second, _ = replay_demo()
    assert first == second
    by_class = {}
    for alert in first:
        by_class.setdefault(alert["threat_class"], alert)
    assert by_class["ddos"]["evidence_features"]["unique_sources"] >= 20
    assert by_class["reconnaissance"]["evidence_features"]["source_host_fanout"] >= 20
    assert by_class["c2_beaconing"]["evidence_features"]["pair_interarrival_mean_s"] == 30.0
    assert by_class["dga_dns_tunnelling"]["evidence_features"]["metadata_only"] is True
    assert by_class["encrypted_session_anomaly"]["evidence_features"]["metadata_only"] is True
    assert by_class["encrypted_session_anomaly"]["evidence_features"]["payload_decrypted"] is False
    assert by_class["data_exfiltration"]["evidence_features"]["out_in_byte_ratio"] >= 8.0


def test_cli_writes_jsonl_alerts(monkeypatch, tmp_path):
    from diodeguard import cli

    output = tmp_path / "alerts.jsonl"
    monkeypatch.setattr(sys, "argv", [
        "diodeguard.cli", "--input", str(DEMO_PATH), "--output", str(output),
    ])
    cli.main()
    alerts = load_alerts(output)
    assert len(alerts) >= 6
    assert {a["threat_class"] for a in alerts} == set(THREAT_CLASSES)
    assert all(not alert_schema_errors(a) for a in alerts)
    # every line is valid JSON emitted by the sink
    for line in output.read_text(encoding="utf-8").splitlines():
        json.loads(line)
