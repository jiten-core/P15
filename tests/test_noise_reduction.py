from __future__ import annotations

from diodeguard.alerts import AlertDeduplicator
from diodeguard.flow_agg import StreamingFlowAggregator, aggregate_events_to_flows, is_pure_ack
from diodeguard.pipeline import PipelineConfig, StreamPipeline


def _ts(sec: int) -> str:
    m, s = divmod(sec, 60)
    return f"2026-12-22T10:{m:02d}:{s:02d}Z"


def test_flow_aggregator_groups_5tuple_and_flushes_on_fin_and_idle():
    agg = StreamingFlowAggregator(idle_timeout_s=15.0, max_flows=16)
    e1 = {
        "timestamp": _ts(0), "flow_id": "p1", "src_ip": "10.0.0.1", "dst_ip": "93.184.216.34",
        "src_port": 51000, "dst_port": 443, "protocol": "TCP", "bytes_out": 60, "packets": 1,
        "tcp_flags": "SYN", "tls_ja4": "t13d1516h2_aabb_ccdd",
    }
    e2 = {
        "timestamp": _ts(1), "flow_id": "p2", "src_ip": "10.0.0.1", "dst_ip": "93.184.216.34",
        "src_port": 51000, "dst_port": 443, "protocol": "TCP", "bytes_out": 1200, "packets": 1,
        "tcp_flags": "PSH,ACK",
    }
    e3 = {
        "timestamp": _ts(2), "flow_id": "p3", "src_ip": "10.0.0.1", "dst_ip": "93.184.216.34",
        "src_port": 51000, "dst_port": 443, "protocol": "TCP", "bytes_out": 52, "packets": 1,
        "tcp_flags": "FIN,ACK",
    }
    assert agg.add(e1) == []
    assert agg.add(e2) == []
    flushed = agg.add(e3)
    assert len(flushed) == 1
    f = flushed[0]
    assert f["packets"] == 3
    assert f["bytes_out"] == 1312.0
    assert f["bytes_in"] is None
    assert f["duration_ms"] == 2000.0
    assert f["tls_ja4"] == "t13d1516h2_aabb_ccdd"
    assert f["interarrival_ms"] == [1000.0, 1000.0]
    assert "SYN" in f["tcp_flags"] and "FIN" in f["tcp_flags"]

    # Idle timeout flush
    agg.add({**e1, "src_port": 52000, "timestamp": _ts(10)})
    idle_flushed = agg.add({**e1, "src_port": 53000, "timestamp": _ts(30)})
    assert len(idle_flushed) == 1
    assert idle_flushed[0]["src_port"] == 52000

    # Batch helper keeps zero payloads
    flows = aggregate_events_to_flows([e1, e2, e3])
    assert len(flows) == 1
    assert "payload" not in flows[0]


def test_pure_ack_packets_do_not_trigger_scan_or_beacon_alerts():
    assert is_pure_ack({"protocol": "TCP", "tcp_flags": "ACK"}) is True
    assert is_pure_ack({"protocol": "TCP", "tcp_flags": "SYN,ACK"}) is False
    assert is_pure_ack({"protocol": "TCP", "tcp_flags": "PSH,ACK"}) is False
    assert is_pure_ack({"protocol": "UDP", "tcp_flags": "ACK"}) is False

    pipe = StreamPipeline(config=PipelineConfig(suppression_seconds=0.0))
    alerts = []
    # 30 pure ACK packets across 30 distinct hosts/ports should NOT trigger scan fan-out.
    for i in range(30):
        alerts.extend(pipe.process({
            "timestamp": _ts(i), "flow_id": f"ack-scan-{i}",
            "src_ip": "10.0.0.5", "dst_ip": f"198.51.100.{i + 1}",
            "src_port": 443, "dst_port": 50000 + i, "protocol": "TCP",
            "bytes_out": 52, "packets": 1, "tcp_flags": "ACK",
        }))
    assert [a for a in alerts if a["threat_class"] == "reconnaissance"] == []

    # 8 perfectly periodic pure ACK packets should NOT trigger C2 beacon.
    for i in range(8):
        alerts.extend(pipe.process({
            "timestamp": _ts(i * 10), "flow_id": f"ack-b-{i}",
            "src_ip": "10.0.0.9", "dst_ip": "198.51.100.9",
            "src_port": 51000, "dst_port": 443, "protocol": "TCP",
            "bytes_out": 52, "packets": 1, "tcp_flags": "ACK",
        }))
    assert [a for a in alerts if a["threat_class"] == "c2_beaconing"] == []


def test_single_source_https_download_suppressed_as_ddos():
    pipe = StreamPipeline(config=PipelineConfig(suppression_seconds=0.0))
    alerts = []
    for i in range(40):
        alerts.extend(pipe.process({
            "timestamp": f"2026-12-22T10:00:00.{i * 20:03d}Z",
            "flow_id": f"dl-{i}",
            "src_ip": "10.0.0.10", "dst_ip": "93.184.216.34",
            "src_port": 54321, "dst_port": 443, "protocol": "TCP",
            "bytes_out": 1400, "packets": 1, "syn": False, "tcp_flags": "PSH,ACK",
        }))
    assert [a for a in alerts if a["threat_class"] == "ddos"] == []


def test_deduplicator_tracks_repeat_count_and_reemits_only_on_escalation():
    dedup = AlertDeduplicator(window_seconds=120.0, max_keys=64)
    sup, st, meta = dedup.check("k1", 100.0, severity="medium")
    assert (sup, st, meta["repeat_count"]) == (False, "new", 1)

    sup, st, meta = dedup.check("k1", 110.0, severity="medium")
    assert (sup, st, meta["repeat_count"]) == (True, "suppressed", 2)

    sup, st, meta = dedup.check("k1", 120.0, severity="low")
    assert (sup, st, meta["repeat_count"]) == (True, "suppressed", 3)

    # Escalation medium -> high MUST re-emit immediately inside the 120s window.
    sup, st, meta = dedup.check("k1", 130.0, severity="high")
    assert (sup, st, meta["repeat_count"]) == (False, "escalated", 4)

    # Same high severity within window suppresses again.
    sup, st, meta = dedup.check("k1", 140.0, severity="high")
    assert (sup, st, meta["repeat_count"]) == (True, "suppressed", 5)

    # Escalation high -> critical re-emits again.
    sup, st, meta = dedup.check("k1", 150.0, severity="critical")
    assert (sup, st, meta["repeat_count"]) == (False, "escalated", 6)

    # Serialization round-trip preserves repeat meta & escalated counter.
    restored = AlertDeduplicator.from_payload(dedup.to_payload())
    assert restored.escalated == 2
    assert restored.suppressed == 3
    sup, st, meta = restored.check("k1", 160.0, severity="critical")
    assert (sup, st, meta["repeat_count"]) == (True, "suppressed", 7)


def test_wifi_google_ipv6_https_burst_does_not_fire_ddos():
    """Reproduces real Jio IPv6 Wi-Fi false positive (3 Google CDN IPs, syn_ratio=0, low entropy)."""
    pipe = StreamPipeline(config=PipelineConfig(suppression_seconds=0.0))
    srcs = ("2001:4860:4828:d00::", "2404:6800:4003:c1c::bc", "2001:4860:4844:400::")
    dst = "2409:40c1:414d:8f94:d47a:6afa:5e78:431b"
    alerts = []
    for i in range(45):
        alerts.extend(pipe.process({
            "timestamp": f"2026-12-22T05:46:00.{i * 20:03d}Z",
            "flow_id": f"wifi-https-{i}",
            "src_ip": srcs[i % 3], "dst_ip": dst,
            "src_port": 443, "dst_port": 53407, "protocol": "TCP",
            "bytes_out": 800, "packets": 1, "syn": False, "tcp_flags": "PSH,ACK",
        }))
    assert [a for a in alerts if a["threat_class"] == "ddos"] == []


def test_millisecond_https_burst_does_not_fire_c2_beacon():
    """Reproduces real 27ms Google HTTPS burst false positive."""
    pipe = StreamPipeline(config=PipelineConfig(suppression_seconds=0.0))
    alerts = []
    for i, ms in enumerate((0, 27, 54)):
        alerts.extend(pipe.process({
            "timestamp": f"2026-12-22T05:46:00.{ms:03d}Z",
            "flow_id": f"ms-b-{i}",
            "src_ip": "2409:40c1:414d:8f94:d47a:6afa:5e78:431b",
            "dst_ip": "2001:4860:4846:400::",
            "src_port": 51000, "dst_port": 443, "protocol": "TCP",
            "bytes_out": 120, "packets": 1, "tcp_flags": "PSH,ACK",
        }))
    assert [a for a in alerts if a["threat_class"] == "c2_beaconing"] == []


def test_ipv6_flow_key_brackets_address():
    from diodeguard.flow_agg import format_flow_key
    fk = format_flow_key({
        "src_ip": "2409:40c1:414d:8f94:d47a:6afa:5e78:431b",
        "dst_ip": "2001:4860:4844:400::",
        "src_port": 53407, "dst_port": 443, "protocol": "TCP",
    })
    assert fk == "[2409:40c1:414d:8f94:d47a:6afa:5e78:431b]:53407->[2001:4860:4844:400::]:443/TCP"


def test_tranco_allowlisted_domain_not_flagged_by_ngram_rule():
    from diodeguard.detectors import DNSAnomalyDetector
    det = DNSAnomalyDetector()
    # Patch intelligence lookup cleanly to simulate a Tranco-allowlisted domain.
    import diodeguard.detectors as dmod
    orig = dmod.is_tranco_allowlisted
    try:
        dmod.is_tranco_allowlisted = lambda _q: True
        hit = det.evaluate(
            {"event_type": "dns", "query_name": "connectivitycheck.gstatic.com.example", "record_type": "A"},
            {"dns_query_length": 33, "dns_query_entropy": 3.75, "dns_ngram_rarity": 0.91},
        )
        assert hit is None
    finally:
        dmod.is_tranco_allowlisted = orig


def test_balanced_live_suppresses_hotspot_keepalives_and_ntp_while_catching_slow_c2():
    # 5 short push-notification keepalives every 2s -> silent under balanced_live
    live_pipe = StreamPipeline(config=PipelineConfig(suppression_seconds=0.0, sensitivity_profile="balanced_live"))
    alerts = []
    for i in range(5):
        alerts.extend(live_pipe.process({
            "timestamp": _ts(i * 2), "flow_id": f"push-{i}",
            "src_ip": "10.1.2.3", "dst_ip": "142.250.1.10",
            "src_port": 51000, "dst_port": 5228, "protocol": "TCP",
            "bytes_out": 80, "packets": 1, "tcp_flags": "PSH,ACK",
        }))
    assert [a for a in alerts if a["threat_class"] == "c2_beaconing"] == []

    # 8 periodic NTP queries every 10s -> silent under balanced_live
    for i in range(8):
        alerts.extend(live_pipe.process({
            "timestamp": _ts(i * 10), "flow_id": f"ntp-{i}",
            "src_ip": "10.1.2.3", "dst_ip": "162.159.200.1",
            "src_port": 49152, "dst_port": 123, "protocol": "UDP",
            "bytes_out": 90, "packets": 1,
        }))
    assert [a for a in alerts if a["threat_class"] == "c2_beaconing"] == []

    # 8 real periodic C2 check-ins every 30s -> STILL DETECTED under balanced_live!
    for i in range(8):
        alerts.extend(live_pipe.process({
            "timestamp": _ts(i * 30), "flow_id": f"real-c2-{i}",
            "src_ip": "10.1.2.3", "dst_ip": "198.51.100.77",
            "src_port": 54000, "dst_port": 8443, "protocol": "TCP",
            "bytes_out": 240, "bytes_in": 180, "packets": 4,
        }))
    assert any(a["threat_class"] == "c2_beaconing" for a in alerts)


def test_live_wifi_pcapng_zero_false_alerts_under_balanced_live():
    from pathlib import Path
    from diodeguard.adapters.pcap import PCAPAdapter
    from diodeguard.pipeline import run_adapter

    wifi_path = Path(__file__).resolve().parents[1] / "var" / "spool" / "live_wifi.pcapng"
    if not wifi_path.is_file():
        return
    pipe = StreamPipeline(config=PipelineConfig(source_id="live_spool", sensitivity_profile="balanced_live"))
    alerts = list(run_adapter(PCAPAdapter(wifi_path, source_id="live_spool"), pipe))
    assert alerts == []


def test_balanced_live_ignores_server_reply_https_beacon_and_ipv6_ndp():
    from diodeguard.detectors import C2BeaconDetector

    det = C2BeaconDetector()
    feats = {
        "detection_profile": "balanced_live",
        "pair_flow_count": 12,
        "pair_interarrival_mean_s": 5.0,
        "pair_interarrival_cv": 0.017,
        "pair_bytes_cv": 0.05,
    }
    # Server HTTPS reply (443 -> ephemeral 36325) must NOT trigger C2 beaconing.
    server_reply = {
        "src_ip": "3.223.242.189",
        "dst_ip": "10.15.206.147",
        "src_port": 443,
        "dst_port": 36325,
        "protocol": "TCP",
        "tcp_flags": "PSH,ACK",
        "bytes_out": 240,
        "bytes_in": None,
    }
    assert det.evaluate(server_reply, feats) is None

    # IPv6 link-local / ICMPv6 Neighbor Discovery must NOT trigger C2 beaconing.
    ndp = {
        "src_ip": "fe80::8403:1cff:fea5:12e",
        "dst_ip": "2402:8100:3290:abc4:e57b:fe2f:9f2b:4561",
        "src_port": None,
        "dst_port": None,
        "protocol": "ICMPV6",
        "bytes_out": 120,
        "bytes_in": None,
    }
    assert det.evaluate(ndp, feats) is None


def test_balanced_live_ignores_dns_lookup_after_cdn_browsing_recon():
    from diodeguard.detectors import ReconnaissanceDetector

    det = ReconnaissanceDetector()
    ev = {
        "src_ip": "2409:40c1:4031:f349:577:b6e1:4ab:30ea",
        "dst_ip": "2409:40c1:4031:f349::64",
        "src_port": 51584,
        "dst_port": 53,
        "protocol": "UDP",
        "bytes_out": 74,
        "bytes_in": None,
    }
    feats = {
        "detection_profile": "balanced_live",
        "source_host_fanout": 20,
        "source_port_fanout": 3,
        "connection_failure_ratio": 0.0,
    }
    assert det.evaluate(ev, feats) is None
