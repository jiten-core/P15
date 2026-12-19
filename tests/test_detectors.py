from diodeguard.pipeline import StreamPipeline

def test_pipeline_requires_identifiers():
    p = StreamPipeline()
    try:
        p.process({"timestamp": "2026-01-01T00:00:00Z"})
    except ValueError:
        return
    assert False, "expected validation error"

def test_alert_schema_and_exfiltration_signal():
    p = StreamPipeline()
    event = {
        "timestamp": "2026-01-01T00:00:00Z", "flow_id": "f1",
        "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1",
        "dst_port": 443, "bytes_out": 200000, "bytes_in": 100,
        "event_type": "flow"
    }
    alerts = p.process(event)
    assert alerts
    assert alerts[0]["threat_class"] == "data_exfiltration"
    assert {"timestamp", "flow_id", "threat_class", "confidence", "severity",
            "evidence_features", "model_version", "explanation"} <= set(alerts[0])
    assert 0 <= alerts[0]["confidence"] <= 1

def test_dns_anomaly_metadata_only():
    p = StreamPipeline()
    event = {
        "timestamp": "2026-01-01T00:00:00Z", "flow_id": "dns1",
        "src_ip": "198.51.100.2", "dst_ip": "203.0.113.53", "dst_port": 53,
        "event_type": "dns",
        "query_name": "a9b8c7d6e5f4g3h2j1k0m9n8p7q6r5s4t3u2v1w0x9.example",
        "record_type": "TXT"
    }
    alerts = p.process(event)
    assert any(a["threat_class"] == "dga_dns_tunnelling" for a in alerts)
    assert all("payload" not in a["evidence_features"] for a in alerts)

def test_regular_beacon_intervals():
    p = StreamPipeline()
    alerts = []
    for i in range(5):
        second = i * 30
        minute, sec = divmod(second, 60)
        event = {
            "timestamp": f"2026-01-01T00:{minute:02d}:{sec:02d}Z",
            "flow_id": f"beacon-{i}", "src_ip": "198.51.100.3",
            "dst_ip": "203.0.113.3", "dst_port": 8443,
            "bytes_out": 100, "bytes_in": 100, "event_type": "flow"
        }
        alerts.extend(p.process(event))
    assert any(a["threat_class"] == "c2_beaconing" for a in alerts)
