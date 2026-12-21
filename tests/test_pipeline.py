from __future__ import annotations

import json

import pytest

from diodeguard.alerts import AlertDeduplicator, JSONLAlertSink, load_alerts
from diodeguard.adapters import JSONLAdapter
from diodeguard.pipeline import (
    BoundedEventBuffer,
    PipelineConfig,
    StreamPipeline,
    run_adapter,
    run_jsonl,
)
from diodeguard.schema import alert_schema_errors, validate_alert


def exfil_event(second: int = 0, flow_id: str | None = None) -> dict:
    return {
        "timestamp": f"2026-01-01T00:00:{second:02d}Z",
        "flow_id": flow_id or f"f-{second}",
        "src_ip": "198.51.100.1",
        "dst_ip": "203.0.113.1",
        "dst_port": 443,
        "bytes_out": 200000,
        "bytes_in": 100,
        "event_type": "flow",
    }


def test_event_by_event_streaming_emits_on_first_matching_event():
    pipeline = StreamPipeline()
    alerts = pipeline.process(exfil_event(0))
    assert len(alerts) == 1
    assert alerts[0]["threat_class"] == "data_exfiltration"
    assert pipeline.metrics.processed == 1
    assert pipeline.metrics.alerts_emitted == 1


def test_alert_contains_tad_schema_and_validation_fields():
    pipeline = StreamPipeline(config=PipelineConfig(source_id="unit-source"))
    alert = pipeline.process(exfil_event(0))[0]
    assert alert_schema_errors(alert) == []
    validate_alert(alert)
    for key in (
        "timestamp", "flow_id", "threat_class", "confidence", "severity",
        "evidence_features", "model_version", "explanation", "schema_version",
        "detector_id", "source_id", "first_seen", "last_seen",
        "deduplication_key", "deduplication_status", "confidence_semantics",
        "missing_fields", "src_ip", "dst_ip",
    ):
        assert key in alert
    assert alert["source_id"] == "unit-source"
    assert alert["detector_id"] == "exfil.directional_ratio"
    assert alert["confidence_semantics"] == "heuristic_score_uncalibrated"
    assert alert["schema_version"] == "1.0"


def test_process_raises_validation_error_but_process_safe_records_metric():
    pipeline = StreamPipeline()
    with pytest.raises(ValueError):
        pipeline.process({"timestamp": "2026-01-01T00:00:00Z"})
    assert pipeline.process_safe({"flow_id": "missing-ts"}) == []
    assert pipeline.metrics.malformed == 1
    assert pipeline.metrics.validation_errors == 1
    assert pipeline.metrics.degraded is True
    assert pipeline.metrics.last_error


def test_run_jsonl_skips_malformed_and_continues():
    lines = [
        "{not json",
        json.dumps({"flow_id": "missing-timestamp"}),
        json.dumps(exfil_event(1)),
        "",
        json.dumps({"timestamp": "2026-01-01T00:00:05Z", "flow_id": "ok", "src_ip": "198.51.100.9",
                    "dst_ip": "203.0.113.9", "bytes_out": 500, "bytes_in": 100}),
    ]
    pipeline = StreamPipeline()
    alerts = list(run_jsonl(lines, pipeline))
    assert len(alerts) == 1
    assert alerts[0]["flow_id"] == "f-1"
    assert pipeline.metrics.processed == 2
    assert pipeline.metrics.accepted == 2
    assert pipeline.metrics.malformed == 2
    assert pipeline.metrics.parse_errors == 1
    assert pipeline.metrics.validation_errors == 1
    assert pipeline.metrics.degraded is True


def test_deduplication_suppresses_duplicate_within_window():
    pipeline = StreamPipeline(config=PipelineConfig(suppression_seconds=15.0))
    first = pipeline.process(exfil_event(0, "dup-1"))
    second = pipeline.process(exfil_event(5, "dup-2"))
    third = pipeline.process(exfil_event(20, "dup-3"))
    assert len(first) == 1
    assert second == []
    assert pipeline.metrics.alerts_suppressed == 1
    assert len(third) == 1
    assert pipeline.metrics.alerts_emitted == 2


def test_alert_deduplicator_bounded_and_disabled():
    dedup = AlertDeduplicator(window_seconds=10.0, max_keys=1)
    assert dedup.should_suppress("a", 0.0) is False
    assert dedup.should_suppress("a", 5.0) is True
    assert dedup.should_suppress("b", 6.0) is False
    assert dedup.evictions >= 1
    disabled = AlertDeduplicator(window_seconds=0.0)
    assert disabled.should_suppress("x", 0.0) is False
    assert disabled.should_suppress("x", 0.1) is False


def test_late_event_dropped_and_counted_without_malformed_increment():
    pipeline = StreamPipeline(config=PipelineConfig(max_lateness_seconds=10.0))
    first = pipeline.process({"timestamp": "2026-01-01T00:00:100Z" if False else "2026-01-01T00:10:00Z",
                              "flow_id": "late-base", "src_ip": "198.51.100.1",
                              "dst_ip": "203.0.113.1", "bytes_out": 100, "bytes_in": 100})
    assert pipeline.last_event is not None
    dropped = pipeline.process({
        "timestamp": "2026-01-01T00:00:01Z",
        "flow_id": "too-late",
        "src_ip": "198.51.100.2",
        "dst_ip": "203.0.113.1",
        "bytes_out": 200000,
        "bytes_in": 100,
    })
    assert dropped == []
    assert pipeline.metrics.late_dropped == 1
    assert pipeline.metrics.malformed == 0
    assert pipeline.metrics.degraded is True
    assert first == []


def test_bounded_event_buffer_and_overload_indicator():
    buffer = BoundedEventBuffer(capacity=2)
    assert buffer.put({"id": 1}) is True
    assert buffer.put({"id": 2}) is True
    assert buffer.put({"id": 3}) is False
    assert buffer.dropped == 1
    assert buffer.degraded is True
    assert buffer.get() == {"id": 1}
    assert buffer.drain() == [{"id": 2}]
    assert buffer.get() is None
    with pytest.raises(ValueError):
        BoundedEventBuffer(0)
    pipeline = StreamPipeline()
    pipeline.record_dropped_event(2, reason="queue full")
    assert pipeline.metrics.dropped_events == 2
    assert pipeline.metrics.degraded is True
    assert pipeline.metrics.last_error == "queue full"
    assert pipeline.metrics_snapshot()["degraded"] is True


def test_pipeline_bounded_buffer_enqueue_drops_and_drains():
    pipeline = StreamPipeline(config=PipelineConfig(max_buffer=1, suppression_seconds=0.0))
    assert pipeline.enqueue(exfil_event(0, "buf-1")) is True
    assert pipeline.enqueue(exfil_event(1, "buf-2")) is False
    assert pipeline.metrics.dropped_events == 1
    assert pipeline.metrics.degraded is True
    assert len(pipeline.buffer) == 1
    alerts = list(pipeline.drain_buffer())
    assert len(alerts) == 1
    assert alerts[0]["flow_id"] == "buf-1"
    assert pipeline.metrics.queue_depth == 0
    assert len(pipeline.buffer) == 0


def test_jsonl_adapter_and_sink_roundtrip(tmp_path):
    source = tmp_path / "input.jsonl"
    source.write_text(
        json.dumps(exfil_event(0)) + "\nnot-json\n[]\n" + json.dumps(exfil_event(30, "f-30")) + "\n",
        encoding="utf-8",
    )
    adapter = JSONLAdapter(source, source_id="roundtrip-source")
    pipeline = StreamPipeline(config=PipelineConfig(source_id="roundtrip-source"))
    alerts = list(run_adapter(adapter, pipeline))
    assert len(alerts) == 2
    assert adapter.parse_errors == 2
    assert pipeline.metrics.malformed == 2
    assert pipeline.metrics.parse_errors == 2
    output = tmp_path / "alerts.jsonl"
    with JSONLAlertSink(output) as sink:
        sink.write_many(alerts)
    loaded = load_alerts(output)
    assert loaded[0]["prev_hash"] == "GENESIS"
    assert loaded[1]["prev_hash"] != "GENESIS"
    assert [{k: v for k, v in a.items() if k != "prev_hash"} for a in loaded] == alerts
    assert load_alerts(tmp_path / "missing.jsonl") == []
