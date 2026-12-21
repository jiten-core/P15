from __future__ import annotations

import json

from diodeguard.adapters import create_adapter, detect_adapter_format
from diodeguard.adapters.suricata import SuricataEVEAdapter, load_suricata_alerts
from diodeguard.correlator import correlate_alerts


def test_suricata_eve_adapter_and_alert_conversion(tmp_path):
    eve_path = tmp_path / "eve.json"
    rows = [
        {
            "timestamp": "2026-12-20T08:03:20.500Z",
            "event_type": "alert",
            "src_ip": "192.0.2.2",
            "dest_ip": "203.0.113.250",
            "src_port": 30001,
            "dest_port": 80,
            "proto": "TCP",
            "payload": "MUST_BE_DROPPED",
            "alert": {"signature": "ET DOS Potential SYN Flood", "category": "Attempted Denial of Service", "severity": 1},
        },
        {
            "timestamp": "2026-12-20T08:03:21.000Z",
            "event_type": "dns",
            "src_ip": "198.51.100.1",
            "dest_ip": "203.0.113.53",
            "proto": "UDP",
            "dns": {"rrname": "example.test", "rrtype": "A"},
        },
        {"timestamp": "2026-12-20T08:03:22.000Z", "event_type": "stats"},
    ]
    eve_path.write_text("\n".join(json.dumps(r) for r in rows) + "\n", encoding="utf-8")

    assert detect_adapter_format(eve_path) == "suricata"
    adapter = create_adapter(eve_path)
    assert isinstance(adapter, SuricataEVEAdapter)
    events = list(adapter.iter_events())
    assert len(events) == 2
    assert "payload" not in events[0]
    assert events[1]["query_name"] == "example.test"
    assert adapter.skipped_events == 1

    alerts = load_suricata_alerts(eve_path)
    assert len(alerts) == 1
    assert alerts[0]["threat_class"] == "ddos"
    assert alerts[0]["evidence_features"]["sensor"] == "suricata"


def test_cross_sensor_correlator_confirms_multi_tool_consensus():
    dg_alert = {
        "timestamp": "2026-12-20T08:03:20.000Z",
        "flow_id": "dg-1",
        "threat_class": "ddos",
        "detector_id": "ddos.rolling_window",
        "source_id": "diodeguard",
        "src_ip": "192.0.2.2",
        "dst_ip": "203.0.113.250",
        "confidence": 0.88,
        "severity": "high",
    }
    suri_alert = {
        "timestamp": "2026-12-20T08:03:25.000Z",
        "flow_id": "suri-1",
        "threat_class": "ddos",
        "detector_id": "suricata.eve_signature",
        "source_id": "suricata-eve",
        "src_ip": "192.0.2.2",
        "dst_ip": "203.0.113.250",
        "confidence": 0.85,
        "severity": "high",
        "evidence_features": {"sensor": "suricata"},
    }
    solo_alert = {
        "timestamp": "2026-12-20T08:05:00.000Z",
        "flow_id": "dg-2",
        "threat_class": "c2_beaconing",
        "detector_id": "c2.beacon_periodicity",
        "source_id": "diodeguard",
        "src_ip": "198.51.100.77",
        "dst_ip": "203.0.113.99",
        "confidence": 0.75,
        "severity": "medium",
    }
    merged = correlate_alerts([dg_alert, solo_alert], [suri_alert], window_seconds=60.0)
    assert len(merged) == 2
    ddos = [a for a in merged if a["threat_class"] == "ddos"][0]
    assert ddos["consensus_tier"] == "multi_sensor_confirmed"
    assert ddos["tool_agreement_count"] == 2
    assert set(ddos["sensor_sources"]) == {"diodeguard", "suricata"}
    assert ddos["confidence"] == 0.92
    solo = [a for a in merged if a["threat_class"] == "c2_beaconing"][0]
    assert solo["consensus_tier"] == "single_sensor"
    assert solo["tool_agreement_count"] == 1
