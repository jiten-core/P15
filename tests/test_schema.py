from __future__ import annotations

import pytest

from diodeguard.schema import (
    Alert,
    CONFIDENCE_SEMANTICS,
    EventValidationError,
    SCHEMA_VERSION,
    alert_schema_errors,
    format_epoch,
    make_deduplication_key,
    normalize_event,
    parse_timestamp,
    validate_alert,
)


def test_normalize_flat_event_keeps_missing_fields_none():
    event = normalize_event({
        "timestamp": "2026-01-01T00:00:00Z",
        "flow_id": "f-1",
        "src_ip": "198.51.100.1",
        "dst_ip": "203.0.113.1",
        "dst_port": 443,
        "bytes_out": 1200,
    })
    assert event.epoch == parse_timestamp("2026-01-01T00:00:00Z")
    assert event.bytes_in is None
    assert event.packets is None
    assert "bytes_in" in event.missing_fields
    assert "packets" in event.missing_fields
    assert not hasattr(event, "payload")
    assert event.source_id is None


def test_normalize_nested_dns_and_tls_metadata():
    event = normalize_event({
        "timestamp": "2026-01-01T00:00:00Z",
        "flow_id": "f-2",
        "src_ip": "198.51.100.2",
        "dst_ip": "203.0.113.53",
        "dns": {"query_name": "example.test", "record_type": "txt"},
        "tls": {"fingerprint": "ja3-abc", "version": "TLS1.3", "sni": "example.test"},
        "source_id": "sensor-a",
    }, source_id="fallback")
    assert event.event_type == "dns"
    assert event.query_name == "example.test"
    assert event.record_type == "TXT"
    assert event.tls_fingerprint == "ja3-abc"
    assert event.tls_version == "TLS1.3"
    assert event.tls_sni == "example.test"
    assert event.source_id == "sensor-a"


@pytest.mark.parametrize("raw", [
    {"flow_id": "f"},
    {"timestamp": "2026-01-01T00:00:00Z"},
    {"timestamp": "not-a-timestamp", "flow_id": "f"},
    {"timestamp": "2026-01-01T00:00:00Z", "flow_id": "f", "bytes_out": "abc"},
    {"timestamp": "2026-01-01T00:00:00Z", "flow_id": "f", "packet_sizes": "bad"},
    {"timestamp": "2026-01-01T00:00:00Z", "flow_id": "f", "packet_sizes": [-1]},
])
def test_normalize_rejects_malformed_records(raw):
    with pytest.raises(EventValidationError):
        normalize_event(raw)


def test_normalize_rejects_non_object():
    with pytest.raises(EventValidationError):
        normalize_event(["not", "an", "object"])  # type: ignore[arg-type]


def test_timestamp_formatting_and_dedup_key_stability():
    epoch = parse_timestamp("2026-12-19T10:00:00+00:00")
    assert format_epoch(epoch) == "2026-12-19T10:00:00Z"
    assert format_epoch(None) is None
    first = make_deduplication_key("det", "ddos", "198.51.100.1", "203.0.113.1")
    second = make_deduplication_key("det", "ddos", "198.51.100.1", "203.0.113.1")
    third = make_deduplication_key("det", "ddos", "198.51.100.2", "203.0.113.1")
    assert first == second
    assert first != third
    assert len(first) == 24


def test_alert_schema_defaults_validate_and_reject_bad_values():
    alert = Alert(
        timestamp="2026-01-01T00:00:00Z",
        flow_id="f-1",
        threat_class="ddos",
        confidence=0.9,
        severity="high",
        evidence_features={"flows": 10},
        model_version="heuristics-v0.1",
        explanation="test",
    ).to_dict()
    assert alert["schema_version"] == SCHEMA_VERSION
    assert alert["confidence_semantics"] == CONFIDENCE_SEMANTICS
    assert alert_schema_errors(alert) == []
    validate_alert(alert)

    bad = dict(alert, confidence=1.5)
    assert alert_schema_errors(bad)
    with pytest.raises(ValueError):
        validate_alert(bad)
    assert alert_schema_errors(dict(alert, threat_class="unknown"))
    assert alert_schema_errors(dict(alert, severity="urgent"))
    assert alert_schema_errors({k: v for k, v in alert.items() if k != "explanation"})
    assert alert_schema_errors(dict(alert, evidence_features=[]))
