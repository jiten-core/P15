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


def test_demo_flows_alert_schema_golden_regression():
    from pathlib import Path
    from diodeguard.adapters.jsonl import JSONLAdapter
    from diodeguard.pipeline import StreamPipeline, run_adapter
    from diodeguard.schema import THREAT_CLASSES

    demo_path = Path(__file__).resolve().parents[1] / "data" / "demo_flows.jsonl"
    pipeline = StreamPipeline()
    alerts = list(run_adapter(JSONLAdapter(demo_path, source_id="demo-golden"), pipeline))

    required_keys = {
        "timestamp", "flow_id", "threat_class", "confidence", "severity",
        "evidence_features", "model_version", "explanation",
        "schema_version", "detector_id", "source_id", "first_seen", "last_seen",
        "deduplication_key", "deduplication_status", "confidence_semantics",
        "missing_fields", "src_ip", "dst_ip",
    }
    for alert in alerts:
        validate_alert(alert)
        assert required_keys.issubset(alert.keys())
        assert "payload" not in alert
        assert "payload" not in alert["evidence_features"]
        if alert["threat_class"] in ("dga_dns_tunnelling", "encrypted_session_anomaly"):
            assert alert["evidence_features"].get("metadata_only") is True
        if alert["threat_class"] == "encrypted_session_anomaly":
            assert alert["evidence_features"].get("payload_decrypted") is False

    emitted_classes = {a["threat_class"] for a in alerts}
    assert emitted_classes == set(THREAT_CLASSES)

    golden_tuples = [(a["flow_id"], a["threat_class"], a["detector_id"], a["severity"]) for a in alerts]
    assert len(golden_tuples) == 10
    assert golden_tuples == [
        ("ddos-030", "ddos", "ddos.rolling_window", "high"),
        ("scan-1", "ddos", "ddos.rolling_window", "high"),
        ("scan-16", "ddos", "ddos.rolling_window", "high"),
        ("scan-20", "reconnaissance", "recon.scan_fanout", "medium"),
        ("beacon-3", "c2_beaconing", "c2.beacon_periodicity", "medium"),
        ("beacon-4", "c2_beaconing", "c2.beacon_periodicity", "medium"),
        ("beacon-5", "c2_beaconing", "c2.beacon_periodicity", "medium"),
        ("dns-anomaly-001", "dga_dns_tunnelling", "dns.entropy_ngram", "high"),
        ("exfil-001", "encrypted_session_anomaly", "tls.metadata_rarity", "medium"),
        ("exfil-001", "data_exfiltration", "exfil.directional_ratio", "high"),
    ]


def test_mitre_tags_and_forensic_hash_chain_verification(tmp_path):
    from diodeguard.alerts import JSONLAlertSink, verify_alert_chain
    from diodeguard.schema import MITRE_ATTACK

    a1 = Alert(
        timestamp="2026-12-20T10:00:00Z", flow_id="f-1", threat_class="ddos",
        confidence=0.9, severity="high", evidence_features={"flows": 50},
        model_version="h-v1", explanation="flood",
    ).to_dict()
    a2 = Alert(
        timestamp="2026-12-20T10:00:05Z", flow_id="f-2", threat_class="c2_beaconing",
        confidence=0.85, severity="high", evidence_features={"cv": 0.02},
        model_version="h-v1", explanation="beacon",
    ).to_dict()
    assert a1["mitre_attack"] == MITRE_ATTACK["ddos"] == "T1498"
    assert a2["mitre_attack"] == MITRE_ATTACK["c2_beaconing"] == "T1071"

    log_path = tmp_path / "alerts_chained.jsonl"
    with JSONLAlertSink(log_path) as sink:
        sink.write(a1)
    with JSONLAlertSink(log_path, append=True) as sink:
        sink.write(a2)

    ok_res = verify_alert_chain(log_path)
    assert ok_res["ok"] is True
    assert ok_res["records"] == 2
    assert ok_res["tampered_at"] is None

    # Tamper line 1 and confirm verification catches it
    tampered = log_path.read_text(encoding="utf-8").replace("flood", "edited")
    log_path.write_text(tampered, encoding="utf-8")
    bad_res = verify_alert_chain(log_path)
    assert bad_res["ok"] is False
    assert bad_res["tampered_at"] == 1
