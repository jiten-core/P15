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
    entity_summary,
    fanout_points,
    filter_alerts,
    format_display_name,
    matches_display_filter,
    parse_alert_epoch,
    passive_file_signature,
    rate_series,
    severity_counts,
    stage_uploaded_capture,
    timeline_points,
    top_destinations,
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


def test_replay_controller_history_includes_flow_metadata():
    controller = ReplayController(DEMO_PATH, source_id="dashboard-test")
    controller.step(3)
    history = list(controller.history)
    assert history[0]["src_ip"] == "198.51.100.1"
    assert history[0]["dst_ip"] == "203.0.113.10"
    assert history[0]["src_port"] == 40000
    assert history[0]["dst_port"] == 443
    assert history[0]["protocol"] == "TCP"
    assert history[0]["bytes_out"] is not None
    assert history[0]["epoch"] is not None
    assert "window_event_count" in history[0]
    metrics = controller.metrics()
    assert metrics["adapter_format"] == "jsonl"
    assert metrics["truncated"] is False
    assert format_display_name("pcap") == "PCAP / pcapng (Wireshark-compatible)"
    assert format_display_name(None) == "Unknown"
    assert format_display_name("custom") == "custom"


def test_replay_controller_auto_detects_pcapng_and_caps_events(tmp_path):
    from datetime import datetime, timezone
    import struct

    def block(block_type: int, body: bytes) -> bytes:
        padded = body + b"\x00" * ((-len(body)) % 4)
        length = 12 + len(padded)
        return (
            struct.pack("<II", block_type, length)
            + padded
            + struct.pack("<I", length)
        )

    src = bytes([198, 51, 100, 20])
    dst = bytes([203, 0, 113, 40])
    tcp = struct.pack("!HHIIBBHHH", 45000, 443, 1, 0, (5 << 4), 0x02, 65535, 0, 0)
    ip = struct.pack(
        "!BBHHHBBH4s4s", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, src, dst
    )
    frame = b"\x00" * 12 + struct.pack("!H", 0x0800) + ip + tcp
    micros = int(round(1700000000.5 * 1_000_000))
    packet_body = struct.pack(
        "<IIIII", 0, (micros >> 32) & 0xFFFFFFFF, micros & 0xFFFFFFFF,
        len(frame), len(frame),
    ) + frame
    pcapng = tmp_path / "upload.pcapng"
    pcapng.write_bytes(b"".join((
        block(0x0A0D0D0A, b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1)),
        block(1, struct.pack("<HHI", 1, 0, 65535)),
        block(6, packet_body),
        block(6, packet_body),
    )))

    controller = ReplayController(pcapng, input_format="auto", max_events=1)
    assert controller.fixture_error is None
    assert controller.adapter_format == "pcap"
    assert controller.total_events == 1
    assert controller.truncated is True
    controller.step(1)
    row = list(controller.history)[0]
    assert row["dst_port"] == 443
    assert row["protocol"] == "TCP"
    assert row["src_ip"] == "198.51.100.20"
    assert row["timestamp"] == (
        datetime.fromtimestamp(1700000000.5, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%f"
        )[:-3] + "Z"
    )


def test_replay_controller_reports_adapter_errors(tmp_path):
    bad = tmp_path / "bad.pcapng"
    bad.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
    controller = ReplayController(bad, input_format="auto")
    assert controller.total_events == 0
    assert controller.finished is True
    assert controller.fixture_errors == 1
    assert controller.fixture_error


def test_stage_uploaded_capture_local_hash_staging(tmp_path):
    payload = b"\xd4\xc3\xb2\xa1" + b"capture-bytes"
    first = stage_uploaded_capture(
        payload, r"..\nested\My Capture.pcapng", staging_dir=tmp_path
    )
    staged = Path(first["path"])
    assert staged.exists()
    assert staged.parent == tmp_path
    assert staged.suffix == ".pcapng"
    assert staged.read_bytes() == payload
    assert first["filename"] == "My Capture.pcapng"
    assert len(first["sha256"]) == 64
    assert first["size_bytes"] == len(payload)

    second = stage_uploaded_capture(
        payload, "copy.PCAPNG", staging_dir=tmp_path
    )
    assert second["path"] == first["path"]
    assert len(list(tmp_path.iterdir())) == 1

    with pytest.raises(ValueError, match="empty"):
        stage_uploaded_capture(b"", "empty.pcap", staging_dir=tmp_path)
    with pytest.raises(ValueError, match="unsupported"):
        stage_uploaded_capture(b"data", "flows.txt", staging_dir=tmp_path)
    with pytest.raises(ValueError, match="limit"):
        stage_uploaded_capture(b"data", "big.pcap", staging_dir=tmp_path, max_bytes=2)


def test_entity_summary_and_top_destinations():
    history = [
        {"epoch": 100.0, "timestamp": "t0", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.8",
         "protocol": "UDP", "event_type": "quic", "tls_fingerprint": "quic-v1-dcid8",
         "bytes_out": 1000, "bytes_in": 500, "packets": 10},
        {"epoch": 110.0, "timestamp": "t1", "src_ip": "198.51.100.2", "dst_ip": "203.0.113.8",
         "protocol": "TCP", "event_type": "flow", "tls_fingerprint": "ja3-demo",
         "bytes_out": 3000, "bytes_in": None, "packets": 20},
        {"epoch": 120.0, "timestamp": "t2", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.53",
         "protocol": "UDP", "event_type": "dns", "query_name": "example.test",
         "bytes_out": 100, "bytes_in": 900, "packets": 2},
    ]
    summary = entity_summary(history)
    assert summary["events"] == 3
    assert summary["unique_sources"] == 2
    assert summary["unique_destinations"] == 2
    assert summary["protocols"] == {"TCP": 1, "UDP": 2}
    assert summary["top_protocol"] == "UDP"
    assert summary["dns_events"] == 1
    assert summary["tls_events"] == 1  # QUIC fingerprint is not counted as TLS
    assert summary["quic_events"] == 1
    assert summary["bytes_out"] == 4100
    assert summary["bytes_in"] == 1400
    assert summary["packets"] == 32
    assert summary["span_seconds"] == 20.0
    assert summary["represented_mbps"] == round(5500 * 8 / 20 / 1_000_000, 6)

    assert entity_summary([])["represented_mbps"] == 0.0

    ranked = top_destinations(history)
    assert [row["Destination"] for row in ranked] == ["203.0.113.8", "203.0.113.53"]
    assert ranked[0]["Events"] == 2
    assert ranked[0]["Bytes out"] == 4000
    assert ranked[0]["Bytes in"] == 500
    assert ranked[0]["Packets"] == 30
    assert top_destinations(history, limit=1)[0]["Destination"] == "203.0.113.8"


def test_passive_file_signature_detects_spool_changes(tmp_path):
    spool = tmp_path / "passive.pcap"
    spool.write_bytes(b"v1-bytes")
    first = passive_file_signature(spool, "passive-adapter")
    assert first[2] == 8
    assert first[3] is not None
    assert passive_file_signature(spool, "passive-adapter") == first

    spool.write_bytes(b"v1-bytes-plus-more")
    changed = passive_file_signature(spool, "passive-adapter")
    assert changed != first
    assert changed[2] > first[2]

    missing = passive_file_signature(tmp_path / "missing.pcap", "passive-adapter")
    assert missing[2] is None and missing[3] is None


def test_matches_display_filter_wireshark_style():
    dns_row = {
        "Timestamp": "t", "Flow": "pcap-1", "Type": "dns", "Proto": "UDP",
        "Source": "198.51.100.10", "Sport": 53100, "Destination": "203.0.113.53",
        "Dport": 53, "Info (metadata only)": "DNS TXT a8f3.example.net",
        "Bytes out": 80, "Bytes in": None, "Packets": 1, "Alerts": 0,
    }
    tls_row = {
        "Timestamp": "t", "Flow": "pcap-2", "Type": "flow", "Proto": "TCP",
        "Source": "198.51.100.20", "Sport": 49100, "Destination": "203.0.113.80",
        "Dport": 443, "Info (metadata only)": "TLS TLS1.3 · SNI telemetry.example.net · ja3-abc",
        "Bytes out": 600, "Bytes in": None, "Packets": 1, "Alerts": 0,
    }
    quic_row = dict(tls_row, Type="quic", Proto="UDP", Dport=443,
                    **{"Info (metadata only)": "QUIC QUICv1 · quic-v1-dcid8"})

    assert matches_display_filter(dns_row, "")
    assert matches_display_filter(dns_row, "dns")
    assert matches_display_filter(dns_row, "udp.dstport == 53")
    assert matches_display_filter(dns_row, "ip.src==198.51.100.10")
    assert matches_display_filter(dns_row, "ip.addr == 203.0.113.53")
    assert matches_display_filter(dns_row, "dns.qry.name contains a8f3")
    assert matches_display_filter(dns_row, "198.51.100.10")  # bare substring
    assert not matches_display_filter(dns_row, "tls")
    assert not matches_display_filter(dns_row, "tcp.dstport == 443")
    assert not matches_display_filter(dns_row, "ip.src == 198.51.100.99")
    assert matches_display_filter(dns_row, "dns ip.src == 198.51.100.10")
    assert not matches_display_filter(dns_row, "dns ip.src == 198.51.100.99")

    assert matches_display_filter(tls_row, "tls")
    assert matches_display_filter(tls_row, "tcp.dstport == 443")
    assert matches_display_filter(tls_row, "tls.sni contains telemetry")
    assert matches_display_filter(tls_row, "tcp.port != 80")
    assert matches_display_filter(quic_row, "quic")
    assert matches_display_filter(quic_row, "udp.port == 443")


def test_replay_controller_metrics_history_behavior_series():
    controller = ReplayController(DEMO_PATH)
    controller.step(64)
    history = list(controller.history)
    assert len(rate_series(history)) > 0
    assert len(dns_points(history)) >= 1
    assert len(fanout_points(history)) == 64
    assert len(beacon_points(history)) >= 1
    assert len(directional_bytes_points(history)) == 64


def test_build_dissection_tree_dns_tls_quic_no_payload():
    from dashboard.logic import build_dissection_tree

    tls_row = {
        "flow_id": "f-tls", "timestamp": "2026-12-20T10:00:00Z", "event_type": "flow",
        "src_ip": "198.51.100.1", "dst_ip": "203.0.113.2", "src_port": 51000, "dst_port": 443,
        "protocol": "TCP", "tls_version": "TLS1.3", "tls_sni": "edge.test",
        "tls_fingerprint": "ja3-abc", "tls_ja4": "t13d020300_aa_bb", "tls_ja3s": "ja3s-xyz",
    }
    tree = build_dissection_tree(tls_row, [{"flow_id": "f-tls", "threat_class": "encrypted_session_anomaly"}])
    assert tree["application"]["tls_ja4"] == "t13d020300_aa_bb"
    assert tree["application"]["tls_ja3s"] == "ja3s-xyz"
    assert tree["privacy"]["metadata_only"] is True
    assert tree["privacy"]["payload_decrypted"] is False
    assert tree["privacy"]["payload_bytes_stored"] == 0
    assert len(tree["linked_alerts"]) == 1
    assert "payload" not in tree["frame"]
    assert "payload" not in tree["application"]

    quic_tree = build_dissection_tree({
        "flow_id": "f-q", "event_type": "quic", "quic_version": "1",
        "quic_packet_type": "initial", "quic_dcid_len": 8,
    })
    assert "QUIC Metadata" in quic_tree["app_label"]
    assert quic_tree["application"]["quic_dcid_len"] == 8

    dns_tree = build_dissection_tree({
        "flow_id": "f-d", "event_type": "dns", "query_name": "a.test", "record_type": "TXT",
    })
    assert "DNS Metadata" in dns_tree["app_label"]
    assert dns_tree["application"]["record_type"] == "TXT"


def test_follow_flow_series_computes_bidirectional_gaps_and_cv():
    from dashboard.logic import follow_flow_series

    history = [
        {"flow_id": "p1", "epoch": 10.0, "timestamp": "t0", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.8", "bytes_out": 500, "bytes_in": 0},
        {"flow_id": "p2", "epoch": 11.0, "timestamp": "t1", "src_ip": "203.0.113.8", "dst_ip": "198.51.100.1", "bytes_out": 1200, "bytes_in": 0},
        {"flow_id": "p3", "epoch": 12.0, "timestamp": "t2", "src_ip": "198.51.100.1", "dst_ip": "203.0.113.8", "bytes_out": 400, "bytes_in": 0},
        {"flow_id": "other", "epoch": 12.5, "timestamp": "t3", "src_ip": "198.51.100.9", "dst_ip": "203.0.113.9", "bytes_out": 999, "bytes_in": 0},
    ]
    res = follow_flow_series(history, "198.51.100.1", "203.0.113.8")
    assert res["count"] == 3
    assert [p["signed_bytes"] for p in res["points"]] == [500.0, -1200.0, 400.0]
    assert res["mean_gap_ms"] == 1000.0
    assert res["gap_cv"] == 0.0
    assert res["out_in_ratio"] == round(900.0 / 1200.0, 3)


def test_threat_analysis_cards_top_talkers_and_peak_spike():
    from dashboard.logic import peak_spike_annotation, threat_analysis_cards, top_talkers

    history = [
        {"epoch": 100.0, "timestamp": "2026-12-20T10:00:00Z", "src_ip": "198.51.100.1",
         "dst_ip": "203.0.113.10", "protocol": "TCP", "syn": True, "source_entropy": 2.5,
         "bytes_out": 5000, "bytes_in": 100, "source_port_fanout": 40, "source_host_fanout": 3},
        {"epoch": 105.0, "timestamp": "2026-12-20T10:00:05Z", "src_ip": "198.51.100.2",
         "dst_ip": "203.0.113.53", "protocol": "UDP", "event_type": "dns",
         "query_name": "a8f3.test", "dns_query_entropy": 4.2, "dns_query_length": 28,
         "bytes_out": 120, "bytes_in": 200},
    ]
    alerts = [
        {"timestamp": "2026-12-20T10:00:00Z", "threat_class": "ddos", "severity": "high",
         "src_ip": "198.51.100.1", "dst_ip": "203.0.113.10"},
        {"timestamp": "2026-12-20T10:00:00Z", "threat_class": "ddos", "severity": "high",
         "src_ip": "198.51.100.1", "dst_ip": "203.0.113.10"},
        {"timestamp": "2026-12-20T10:00:05Z", "threat_class": "dga_dns_tunnelling", "severity": "medium",
         "src_ip": "198.51.100.2", "dst_ip": "203.0.113.53"},
    ]
    cards = threat_analysis_cards(history, alerts)
    assert len(cards) == 6
    by_key = {c["key"]: c for c in cards}
    assert by_key["ddos"]["alerts"] == 2
    assert by_key["ddos"]["severity"] == "high"
    assert by_key["dga_dns_tunnelling"]["alerts"] == 1
    assert by_key["reconnaissance"]["metrics"][0][1] == "40"

    talkers = top_talkers(history, alerts, limit=5)
    assert talkers[0]["src_ip"] == "198.51.100.1"
    assert talkers[0]["count"] == 2
    assert talkers[0]["share_pct"] == 66.7

    series = [
        {"epoch": 100.0, "timestamp": "2026-12-20T10:00:00Z", "events_per_second": 12.0},
        {"epoch": 105.0, "timestamp": "2026-12-20T10:00:05Z", "events_per_second": 2.0},
    ]
    peak = peak_spike_annotation(series, alerts)
    assert peak["events_per_second"] == 12.0
    assert peak["threat_class"] == "ddos"


def test_sensor_badge_and_real_sensor_status(tmp_path):
    from dashboard.logic import read_real_sensor_status, sensor_badge

    assert sensor_badge({"detector_id": "ddos.rolling_window"}) == "DG"
    assert sensor_badge({"sensor_sources": ["diodeguard", "zeek"]}) == "DG+Z"
    assert sensor_badge({"sensor_sources": ["diodeguard", "suricata"]}) == "DG+S"
    assert sensor_badge({"sensor_sources": ["diodeguard", "zeek", "suricata"]}) == "DG+Z+S"

    statuses = read_real_sensor_status(tmp_path)
    by_lbl = {s["label"]: s["value"] for s in statuses}
    assert by_lbl["spool"] == "idle"
    assert by_lbl["zeek"] == "not configured"
    assert by_lbl["suricata"] == "not configured"
    assert by_lbl["worker"] == "not configured"
