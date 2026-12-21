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

def test_ddos_diverse_source_burst():
    p = StreamPipeline()
    alerts = []
    for i in range(35):
        event = {
            "timestamp": "2026-01-01T00:00:00Z", "flow_id": f"ddos-{i}",
            "src_ip": f"198.51.100.{i+1}", "dst_ip": "203.0.113.10",
            "dst_port": 443, "bytes_out": 500, "bytes_in": 100
        }
        alerts.extend(p.process(event))
    assert any(a["threat_class"] == "ddos" for a in alerts)

def test_source_fanout_scan_signal():
    p = StreamPipeline()
    alerts = []
    for i in range(22):
        event = {
            "timestamp": "2026-01-01T00:00:00Z", "flow_id": f"scan-{i}",
            "src_ip": "198.51.100.240", "dst_ip": f"203.0.113.{i+1}",
            "dst_port": 1000+i, "bytes_out": 100, "bytes_in": 0
        }
        alerts.extend(p.process(event))
    assert any(a["threat_class"] == "reconnaissance" for a in alerts)

def test_tls_metadata_anomaly_does_not_require_payload():
    p = StreamPipeline()
    event = {
        "timestamp": "2026-01-01T00:00:00Z", "flow_id": "tls-meta-1",
        "src_ip": "198.51.100.5", "dst_ip": "203.0.113.5",
        "dst_port": 443, "tls_fingerprint": "ja4-test-rare",
        "tls_fingerprint_rare": True
    }
    alerts = p.process(event)
    match = [a for a in alerts if a["threat_class"] == "encrypted_session_anomaly"]
    assert match and match[0]["evidence_features"]["metadata_only"] is True


def _ts(second: int) -> str:
    minute, sec = divmod(second, 60)
    hour, minute = divmod(minute, 60)
    return f"2026-01-01T{hour:02d}:{minute:02d}:{sec:02d}Z"


def test_benign_traffic_produces_no_alerts():
    p = StreamPipeline(config=None)
    events = [
        {"timestamp": _ts(0), "flow_id": "benign-1", "src_ip": "198.51.100.1",
         "dst_ip": "203.0.113.1", "dst_port": 443, "protocol": "TCP",
         "bytes_out": 5000, "bytes_in": 100, "packets": 5},
        {"timestamp": _ts(1), "flow_id": "benign-dns", "src_ip": "198.51.100.1",
         "dst_ip": "203.0.113.53", "dst_port": 53, "protocol": "UDP",
         "event_type": "dns", "query_name": "www.example.com", "record_type": "A",
         "bytes_out": 60, "bytes_in": 120},
        {"timestamp": _ts(2), "flow_id": "benign-tls", "src_ip": "198.51.100.1",
         "dst_ip": "203.0.113.1", "dst_port": 443, "protocol": "TCP",
         "bytes_out": 800, "bytes_in": 600, "tls_fingerprint": "ja3-common"},
    ]
    for i, second in enumerate((100, 110, 150, 165)):
        events.append({
            "timestamp": _ts(second), "flow_id": f"irregular-{i}",
            "src_ip": "198.51.100.2", "dst_ip": "203.0.113.2", "dst_port": 8443,
            "bytes_out": 100, "bytes_in": 100,
        })
    alerts = []
    for event in events:
        alerts.extend(p.process(event))
    assert alerts == []
    assert p.metrics.processed == len(events)
    assert p.metrics.degraded is False


def test_benign_counterexamples_per_threat_class():
    # DDoS: moderate fan-in stays below both broad-source and rate-spike rules.
    ddos = StreamPipeline()
    ddos_alerts = []
    for i in range(10):
        ddos_alerts.extend(ddos.process({
            "timestamp": _ts(0), "flow_id": f"safe-ddos-{i}",
            "src_ip": f"198.51.100.{i % 5 + 1}", "dst_ip": "203.0.113.20",
            "dst_port": 443, "protocol": "TCP",
            "bytes_out": 1000, "bytes_in": 1000,
        }))
    assert ddos_alerts == []

    # Reconnaissance: a handful of hosts/ports from one source is normal browsing.
    recon = StreamPipeline()
    recon_alerts = []
    for i in range(10):
        recon_alerts.extend(recon.process({
            "timestamp": _ts(10), "flow_id": f"safe-scan-{i}",
            "src_ip": "198.51.100.30", "dst_ip": f"203.0.113.{i + 1}",
            "dst_port": 8000 + i, "protocol": "TCP",
            "bytes_out": 120, "bytes_in": 120,
        }))
    assert recon_alerts == []

    # C2 beaconing: repeated pair with irregular intervals is not periodic.
    beacon = StreamPipeline()
    beacon_alerts = []
    for i, second in enumerate((20, 30, 70, 90)):
        beacon_alerts.extend(beacon.process({
            "timestamp": _ts(second), "flow_id": f"safe-beacon-{i}",
            "src_ip": "198.51.100.40", "dst_ip": "203.0.113.40",
            "dst_port": 8443, "bytes_out": 100, "bytes_in": 100,
        }))
    assert beacon_alerts == []

    # DGA / DNS tunnel: normal short, low-entropy domain metadata.
    dns = StreamPipeline()
    dns_alerts = []
    for i, name in enumerate(("www.example.com", "mail.example.org")):
        dns_alerts.extend(dns.process({
            "timestamp": _ts(30 + i), "flow_id": f"safe-dns-{i}",
            "src_ip": "198.51.100.50", "dst_ip": "203.0.113.53",
            "dst_port": 53, "protocol": "UDP", "event_type": "dns",
            "query_name": name, "record_type": "A",
        }))
    assert dns_alerts == []

    # Encrypted metadata: a common fingerprint on an observed destination with
    # stable packet sizes lacks the required correlated anomalies.
    tls = StreamPipeline()
    tls_alerts = []
    for i, second in enumerate((40, 55)):
        tls_alerts.extend(tls.process({
            "timestamp": _ts(second), "flow_id": f"safe-tls-{i}",
            "src_ip": "198.51.100.60", "dst_ip": "203.0.113.60",
            "dst_port": 443, "protocol": "TCP",
            "bytes_out": 800, "bytes_in": 600, "packets": 4,
            "tls_fingerprint": "ja3-common",
            "tls_version": "TLS1.3",
            "packet_sizes": [500, 500, 500],
        }))
    assert tls_alerts == []

    # Exfiltration: high-ish ratio below volume thresholds, and missing bytes_in
    # stays missing instead of being coerced to zero.
    exfil = StreamPipeline()
    assert exfil.process({
        "timestamp": _ts(60), "flow_id": "safe-exfil-small",
        "src_ip": "198.51.100.70", "dst_ip": "203.0.113.70",
        "dst_port": 443, "bytes_out": 20000, "bytes_in": 100,
    }) == []
    missing_in = StreamPipeline()
    assert missing_in.process({
        "timestamp": _ts(61), "flow_id": "safe-exfil-missing",
        "src_ip": "198.51.100.71", "dst_ip": "203.0.113.71",
        "dst_port": 443, "bytes_out": 200000,
    }) == []
    assert missing_in.metrics.degraded is False


def test_tls_correlated_metadata_signals_trigger_without_payload():
    from diodeguard.pipeline import PipelineConfig
    p = StreamPipeline(config=PipelineConfig(suppression_seconds=0.0))
    base = {
        "src_ip": "198.51.100.5", "dst_ip": "203.0.113.5", "dst_port": 443,
        "protocol": "TCP", "bytes_out": 500, "bytes_in": 400, "packets": 4,
    }
    alerts = []
    alerts.extend(p.process({**base, "timestamp": _ts(0), "flow_id": "pre-1"}))
    alerts.extend(p.process({**base, "timestamp": _ts(30), "flow_id": "pre-2"}))
    alerts.extend(p.process({
        **base, "timestamp": _ts(60), "flow_id": "corr-1",
        "tls_fingerprint": "ja3-new-correlated",
        "packet_sizes": [1, 1, 5000],
    }))
    match = [a for a in alerts if a["threat_class"] == "encrypted_session_anomaly"]
    assert match
    signals = match[0]["evidence_features"]["correlated_signals"]
    assert "fingerprint_novelty" in signals
    assert "timing_regularity" in signals
    assert "packet_size_variability" in signals
    assert match[0]["evidence_features"]["payload_decrypted"] is False


def test_tls_ja4_and_ja3s_client_server_correlation():
    from diodeguard.pipeline import PipelineConfig
    p = StreamPipeline(config=PipelineConfig(suppression_seconds=0.0))
    # ClientHello with JA4 + JA3
    p.process({
        "timestamp": _ts(0), "flow_id": "ch-1",
        "src_ip": "198.51.100.88", "dst_ip": "203.0.113.88",
        "src_port": 51000, "dst_port": 443, "protocol": "TCP",
        "tls_fingerprint": "ja3-rare-client",
        "tls_ja4": "t13d020300_aabbccddeeff_112233445566",
        "tls_version": "TLS1.3",
    })
    # ServerHello from server -> client with JA3S + destination novelty
    alerts = p.process({
        "timestamp": _ts(1), "flow_id": "sh-1",
        "src_ip": "203.0.113.88", "dst_ip": "198.51.100.88",
        "src_port": 443, "dst_port": 51000, "protocol": "TCP",
        "tls_ja3s": "ja3s-rare-server",
        "tls_version": "TLS1.3",
    })
    match = [a for a in alerts if a["threat_class"] == "encrypted_session_anomaly"]
    assert match
    ev = match[0]["evidence_features"]
    assert ev["tls_ja3s"] == "ja3s-rare-server"
    assert ev["tls_correlated_client_fp"] == "t13d020300_aabbccddeeff_112233445566"
    assert "client_server_pair_novelty" in ev["correlated_signals"]
    assert ev["metadata_only"] is True
    assert ev["payload_decrypted"] is False


def test_ddos_suppresses_benign_single_source_non_syn_burst():
    p = StreamPipeline()
    alerts = []
    for i in range(25):
        alerts.extend(p.process({
            "timestamp": f"2026-12-20T09:30:57.{i * 20:03d}Z",
            "flow_id": f"https-{i}",
            "src_ip": "198.51.100.42",
            "dst_ip": "203.0.113.42",
            "src_port": 54321,
            "dst_port": 443,
            "protocol": "TCP",
            "bytes_out": 1200,
            "packets": 1,
            "syn": False,
        }))
    assert [a for a in alerts if a["threat_class"] == "ddos"] == []


def test_ddos_detects_udp_reflection_and_ignores_low_rate_ntp():
    benign = StreamPipeline()
    benign_alerts = []
    for i in range(4):
        benign_alerts.extend(benign.process({
            "timestamp": f"2026-12-20T10:00:{i * 10:02d}Z",
            "flow_id": f"ntp-{i}",
            "src_ip": "198.51.100.123",
            "dst_ip": "203.0.113.10",
            "src_port": 123,
            "dst_port": 49152,
            "protocol": "UDP",
            "bytes_out": 90,
            "bytes_in": 90,
            "packets": 1,
        }))
    assert [a for a in benign_alerts if a["threat_class"] == "ddos"] == []

    attack = StreamPipeline()
    attack_alerts = []
    for i in range(20):
        attack_alerts.extend(attack.process({
            "timestamp": f"2026-12-20T10:01:00.{i * 30:03d}Z",
            "flow_id": f"refl-{i}",
            "src_ip": f"198.51.100.{i + 1}",
            "dst_ip": "203.0.113.100",
            "src_port": 123,
            "dst_port": 51000,
            "protocol": "UDP",
            "bytes_out": 18000,
            "bytes_in": 200,
            "packets": 12,
        }))
    ddos = [a for a in attack_alerts if a["threat_class"] == "ddos"]
    assert ddos
    assert ddos[0]["evidence_features"]["udp_reflection"] is True
    assert ddos[0]["evidence_features"]["reflector_src_port"] == 123
