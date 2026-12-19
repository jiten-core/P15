from __future__ import annotations

from datetime import datetime, timezone

from diodeguard.features import FeatureConfig, RollingFeatures, char_entropy
from diodeguard.schema import normalize_event


def _ts(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def make_event(epoch: float, **overrides):
    raw = {
        "timestamp": _ts(epoch),
        "flow_id": overrides.pop("flow_id", f"f-{epoch}"),
        "src_ip": "198.51.100.10",
        "dst_ip": "203.0.113.10",
        "src_port": 50000,
        "dst_port": 443,
        "protocol": "TCP",
        "bytes_out": 1000,
        "bytes_in": 500,
        "packets": 5,
        "duration_ms": 100,
        "event_type": "flow",
    }
    raw.update(overrides)
    return normalize_event(raw)


def test_missing_fields_stay_missing_not_zero():
    features = RollingFeatures()
    event = make_event(100, bytes_in=None)
    snap = features.add(event)
    assert event.bytes_in is None
    assert snap["out_in_byte_ratio"] is None
    assert "bytes_in" in snap["missing_fields"]
    zero_event = make_event(101, bytes_in=0, bytes_out=1000)
    snap_zero = features.add(zero_event)
    assert snap_zero["out_in_byte_ratio"] == 1000.0


def test_state_caps_evictions_and_ttl_expiry():
    cfg = FeatureConfig(max_keys=2, max_events=3, ttl_seconds=5.0, max_fanout=4)
    features = RollingFeatures(config=cfg)
    for i in range(4):
        features.add(make_event(100 + i * 0.1, flow_id=f"s{i}", src_ip=f"198.51.100.{i + 1}"))
    stats = features.stats()
    assert len(features.events) == 3
    assert len(features.by_source) <= 2
    assert len(features.by_pair) <= 2
    assert len(features.by_dest) <= 2
    assert stats["evictions"] > 0
    assert stats["max_keys"] == 2
    # expire old state once event time jumps beyond TTL
    features.add(make_event(200, flow_id="late-state", src_ip="198.51.100.99"))
    stats_after = features.stats()
    assert stats_after["expired_keys"] > 0


def test_late_event_policy_counts_dropped_and_accepted():
    cfg = FeatureConfig(max_lateness_seconds=10.0)
    features = RollingFeatures(config=cfg)
    features.add(make_event(100))
    too_late = features.add(make_event(50))
    assert too_late["late_dropped"] is True
    assert features.late_dropped == 1
    accepted_late = features.add(make_event(95))
    assert accepted_late["late_accepted"] is True
    assert accepted_late["late_dropped"] is False
    assert features.late_accepted == 1
    assert features.watermark == 100.0


def test_ddos_windows_rates_sources_protocol_and_syn():
    features = RollingFeatures()
    snap = None
    for i in range(6):
        snap = features.add(make_event(
            1000 + i * 0.1,
            flow_id=f"d{i}",
            src_ip=f"198.51.100.{i + 1}",
            dst_ip="203.0.113.50",
            protocol="TCP",
            syn=(i % 2 == 0),
            tcp_flags="SYN" if i % 2 == 0 else "ACK",
        ))
    assert snap["window_event_count"] == 6
    assert snap["unique_sources"] == 6
    assert snap["flows_per_sec"] >= 1.0
    assert snap["syn_ratio"] == 0.5
    assert snap["protocol_mix"] == {"TCP": 1.0}
    assert set(snap["ddos_windows"]) == {"1s", "10s", "60s"}
    assert snap["source_entropy"] > 0


def test_pair_beacon_and_consistency_features():
    features = RollingFeatures()
    snap = None
    for i in range(4):
        snap = features.add(make_event(
            2000 + i * 30,
            flow_id=f"b{i}",
            src_ip="198.51.100.77",
            dst_ip="203.0.113.77",
            dst_port=8443,
            bytes_out=250,
            bytes_in=200,
            packets=4,
        ))
    assert snap["pair_flow_count"] == 4
    assert snap["pair_interarrival_mean_s"] == 30.0
    assert snap["pair_interarrival_cv"] == 0.0
    assert snap["pair_interval_regularity"] == 1.0
    assert snap["destination_set_size"] == 1
    assert snap["pair_time_of_day_consistency"] is not None


def test_scan_fanout_windows_and_outcome_ratio():
    features = RollingFeatures()
    for i in range(12):
        snap = features.add(make_event(
            3000,
            flow_id=f"scan{i}",
            src_ip="198.51.100.240",
            dst_ip=f"203.0.113.{i + 1}",
            dst_port=1000 + i,
            connection_outcome="blocked" if i % 3 == 0 else "open",
        ))
    assert snap["source_host_fanout"] == 12
    assert snap["source_port_fanout"] == 12
    assert snap["source_distinct_services"] > 0
    assert snap["connection_failure_ratio"] == 0.3333
    assert set(snap["scan_by_window"]) == {"10s", "60s", "300s"}


def test_dns_features_entropy_ngram_record_mix_and_asymmetry():
    features = RollingFeatures()
    first_name = "a9b8c7d6e5f4g3h2j1k0m9n8p7q6r5s4t3u2v1w0x9.example"
    snap = features.add(make_event(
        4000,
        flow_id="dns1",
        src_ip="198.51.100.80",
        dst_ip="203.0.113.53",
        dst_port=53,
        protocol="UDP",
        event_type="dns",
        query_name=first_name,
        record_type="TXT",
        bytes_out=220,
        bytes_in=50,
    ))
    assert snap["dns_query_length"] == len(first_name)
    assert snap["dns_query_entropy"] == round(char_entropy(first_name), 4)
    assert snap["dns_ngram_rarity"] == 1.0
    assert snap["dns_label_count"] == 2
    assert snap["dns_max_label_length"] == len(first_name.split(".")[0])
    assert snap["dns_record_type_mix"] == {"TXT": 1.0}
    assert snap["dns_unique_subdomains"] == 1
    assert snap["dns_queries_per_minute"] == 1
    assert snap["dns_response_asymmetry"] == round(50 / 220, 4)
    second = features.add(make_event(
        4001,
        flow_id="dns2",
        src_ip="198.51.100.80",
        dst_ip="203.0.113.53",
        dst_port=53,
        protocol="UDP",
        event_type="dns",
        query_name=first_name,
        record_type="A",
        bytes_out=220,
        bytes_in=80,
    ))
    assert second["dns_ngram_rarity"] == 0.0
    assert second["dns_unique_subdomains"] == 1
    assert second["dns_queries_per_minute"] == 2


def test_tls_fingerprint_prevalence_novelty_and_packet_summaries():
    features = RollingFeatures()
    first = features.add(make_event(
        5000,
        flow_id="tls1",
        dst_ip="203.0.113.90",
        tls_fingerprint="ja3-demo",
        tls_version="TLS1.3",
        packet_sizes=[100, 200, 300],
    ))
    assert first["destination_novel"] is True
    assert first["tls_fingerprint_first_seen"] is True
    assert first["tls_fingerprint_seen_count"] == 0
    assert first["tls_fingerprint_prevalence"] == 1.0
    assert first["tls_packet_size_summary"]["packet_size_mean"] == 200.0
    assert first["tls_packet_size_summary"]["packet_size_cv"] is not None
    second = features.add(make_event(
        5001,
        flow_id="tls2",
        dst_ip="203.0.113.90",
        tls_fingerprint="ja3-demo",
        tls_version="TLS1.3",
    ))
    assert second["destination_novel"] is False
    assert second["tls_fingerprint_first_seen"] is False
    assert second["tls_fingerprint_seen_count"] == 1
    assert second["tls_fingerprint_prevalence"] == 1.0


def test_exfil_window_features_and_missing_byte_completeness():
    features = RollingFeatures()
    for i in range(3):
        snap = features.add(make_event(
            6000 + i,
            flow_id=f"ex{i}",
            src_ip="198.51.100.90",
            dst_ip="203.0.113.90",
            bytes_out=120000,
            bytes_in=1000,
        ))
    assert snap["out_in_byte_ratio"] == 120.0
    assert snap["sustained_bytes_out"] == 360000.0
    assert snap["sustained_out_in_ratio"] == 120.0
    assert snap["large_flow_count"] == 3
    assert snap["sustained_outbound_rate_bytes_per_s"] is not None
    assert snap["baseline_deviation"] is None  # identical flows have zero variance

    incomplete = features.add(make_event(
        6005,
        flow_id="ex-missing",
        src_ip="198.51.100.90",
        dst_ip="203.0.113.90",
        bytes_out=100000,
        bytes_in=None,
    ))
    assert incomplete["out_in_byte_ratio"] is None
    window = incomplete["exfil_by_window"]["300s"]
    assert window["missing_bytes_in"] == 1
    assert window["out_in_ratio"] is None
    # Zero variance in the prior baseline means z-score deviation is undefined.
    assert incomplete["baseline_deviation"] is None
    features.add(make_event(6006, flow_id="vary", src_ip="198.51.100.90",
                            dst_ip="203.0.113.90", bytes_out=1000, bytes_in=1000))
    varied = features.add(make_event(6007, flow_id="vary-2", src_ip="198.51.100.90",
                                     dst_ip="203.0.113.90", bytes_out=100000, bytes_in=1000))
    assert varied["baseline_deviation"] is not None
