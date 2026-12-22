from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path

from diodeguard.adapters.jsonl import JSONLAdapter
from diodeguard.intel import (
    BUNDLED_JA3_PATH,
    BUNDLED_TRANCO_PATH,
    lookup_ja3,
    tranco_bigram_perplexity,
)
from diodeguard.pipeline import PipelineConfig, StreamPipeline


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def test_jsonl_adapter_skips_invalid_utf8_bytes_without_crashing(tmp_path: Path) -> None:
    p = tmp_path / "corrupt_utf8.jsonl"
    valid_a = json.dumps({"timestamp": _iso(1766400000.0), "flow_id": "ok-1", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"})
    valid_b = json.dumps({"timestamp": _iso(1766400001.0), "flow_id": "ok-2", "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2"})
    p.write_bytes(
        valid_a.encode("utf-8") + b"\n"
        + b"\xff\xfe\x00\x01bad-utf8\n"
        + b"{broken json\n"
        + valid_b.encode("utf-8") + b"\n"
    )
    ad = JSONLAdapter(p)
    events = list(ad.iter_events())
    assert [e["flow_id"] for e in events] == ["ok-1", "ok-2"]
    assert ad.parse_errors == 2
    assert ad.lines_read == 4


def test_tcp_443_compact_ack_server_replies_do_not_trigger_recon() -> None:
    t0 = 1766405000.0
    for profile in ("balanced_live", "public_high_noise"):
        for flags in ("A", "PA", "ACK", "0x10", "0x18"):
            pipe = StreamPipeline(config=PipelineConfig(detection_profile=profile))
            alerts = []
            for i in range(100):
                alerts.extend(pipe.process_safe({
                    "timestamp": _iso(t0 + i * 0.02),
                    "flow_id": f"reply-{flags}-{i}",
                    "src_ip": "172.16.1.10",
                    "dst_ip": "10.30.0.50",
                    "src_port": 443,
                    "dst_port": 45000 + i,
                    "protocol": "TCP",
                    "bytes_out": 1400,
                    "bytes_in": 0,
                    "packets": 1,
                    "duration_ms": 1.0,
                    "tcp_flags": flags,
                }))
            assert not any(a["threat_class"] == "reconnaissance" for a in alerts), f"FP for {profile}/{flags}"


def test_compact_syn_scan_from_low_port_still_triggers_recon() -> None:
    t0 = 1766405000.0
    pipe = StreamPipeline(config=PipelineConfig(detection_profile="public_high_noise"))
    alerts = []
    for p in range(1, 81):
        alerts.extend(pipe.process_safe({
            "timestamp": _iso(t0 + p * 0.05),
            "flow_id": f"syn-{p}",
            "src_ip": "198.51.100.99",
            "dst_ip": "10.10.0.20",
            "src_port": 80,
            "dst_port": 1024 + p,
            "protocol": "TCP",
            "bytes_out": 60,
            "bytes_in": 0,
            "packets": 1,
            "duration_ms": 5.0,
            "tcp_flags": "S",
        }))
    assert any(a["threat_class"] == "reconnaissance" for a in alerts)


def test_bundled_offline_intel_fallback_present_and_functional() -> None:
    assert BUNDLED_JA3_PATH.is_file()
    assert BUNDLED_TRANCO_PATH.is_file()
    raw_ja3 = json.loads(BUNDLED_JA3_PATH.read_text(encoding="utf-8"))
    assert len(raw_ja3.get("ja3", {})) >= 50
    sample_fp = next(iter(raw_ja3["ja3"].keys()))
    assert lookup_ja3(sample_fp) is not None
    ppl_good = tranco_bigram_perplexity("google.com")
    ppl_dga = tranco_bigram_perplexity("xq9z7k2m4p8r1t5w.xyz")
    assert ppl_good is not None and ppl_dga is not None and ppl_dga > ppl_good


def test_akamai_cdn_allowlisted_and_synack_replies_ignored() -> None:
    from diodeguard.intel import is_tranco_allowlisted
    assert is_tranco_allowlisted("cdn-1234567890.akamaized.net", allow_cdn_subdomains=True)

    t0 = 1766410000.0
    pipe = StreamPipeline(config=PipelineConfig(detection_profile="balanced_live"))
    alerts = []
    for i in range(40):
        alerts.extend(pipe.process_safe({
            "timestamp": _iso(t0 + i * 0.2),
            "flow_id": f"srv-sa-{i}",
            "src_ip": "10.0.0.10",
            "dst_ip": "10.0.0.20",
            "src_port": 443,
            "dst_port": 52000 + i,
            "protocol": "TCP",
            "bytes_out": 60,
            "bytes_in": 0,
            "packets": 1,
            "tcp_flags": "SYN|ACK",
        }))
    assert not any(a["threat_class"] == "reconnaissance" for a in alerts)


def test_one_way_udp_443_flood_detected_in_balanced_live() -> None:
    t0 = 1766420000.0
    pipe = StreamPipeline(config=PipelineConfig(detection_profile="balanced_live"))
    alerts = []
    for i in range(250):
        alerts.extend(pipe.process_safe({
            "timestamp": _iso(t0 + i * 0.001),
            "flow_id": f"udp443-{i}",
            "src_ip": "203.0.113.200",
            "dst_ip": "198.51.100.10",
            "src_port": 44444,
            "dst_port": 443,
            "protocol": "UDP",
            "bytes_out": 1200,
            "bytes_in": 0,
            "packets": 1,
        }))
    assert any(a["threat_class"] == "ddos" for a in alerts)


def test_schema_validation_and_unix_epoch_support() -> None:
    import pytest
    from diodeguard.schema import EventValidationError, normalize_event

    ev = normalize_event({"timestamp": 1766400000.5, "flow_id": "epoch-1", "src_ip": "10.0.0.1"})
    assert ev.epoch == 1766400000.5
    assert ev.timestamp.endswith("Z")

    for bad in (
        {"timestamp": "2026-12-19T10:00:00Z", "flow_id": "b1", "bytes_out": -10},
        {"timestamp": "2026-12-19T10:00:00Z", "flow_id": "b2", "dst_port": 99999},
        {"timestamp": "2026-12-19T10:00:00Z", "flow_id": "b3", "src_ip": "10.0.0.1\r\nFAKE"},
    ):
        with pytest.raises(EventValidationError):
            normalize_event(bad)


def test_preflight_ok_message_and_bom_config_and_worker_checkpoint_outside_spool(tmp_path: Path) -> None:
    from diodeguard.config import RuntimeConfig
    from diodeguard.service import preflight
    from diodeguard.worker import WorkerRuntime

    spool = tmp_path / "spool"
    state = tmp_path / "state"
    spool.mkdir()
    state.mkdir()
    cfg_path = tmp_path / "cfg_bom.json"
    cfg_path.write_text(
        json.dumps({
            "spool_dir": str(spool),
            "alerts_path": str(state / "alerts.jsonl"),
            "checkpoint_path": str(state / "checkpoint.json"),
            "health_state_path": str(state / "health.json"),
            "lock_path": str(state / "worker.lock"),
        }),
        encoding="utf-8-sig",
    )
    cfg = RuntimeConfig.from_file(cfg_path)
    report = preflight(cfg)
    assert report["ok"] is True
    for chk in report["checks"]:
        if chk["ok"]:
            assert "not writable" not in chk["detail"]
    worker = WorkerRuntime(cfg)
    assert worker.collector is not None
    assert worker.collector.checkpoint_path.parent.resolve() == state.resolve()


def test_api_csrf_guard_security_headers_and_garbage_upload_rejected(tmp_path: Path) -> None:
    from fastapi.testclient import TestClient
    from api.server import create_app

    app = create_app()
    app.state.dg.feedback_path = tmp_path / "feedback.jsonl"
    app.state.dg.allowlist_path = tmp_path / "allowlist.json"
    app.state.dg.legacy_allowlist_path = tmp_path / "legacy_allowlist.json"
    client = TestClient(app)

    r_get = client.get("/api/health")
    assert r_get.status_code == 200
    assert r_get.headers.get("x-content-type-options") == "nosniff"
    assert r_get.headers.get("x-frame-options") == "DENY"
    assert "default-src 'self'" in (r_get.headers.get("content-security-policy") or "")

    r_csrf = client.post(
        "/api/profile/select",
        json={"profile": "public_high_noise"},
        headers={"Origin": "https://evil.example.com"},
    )
    assert r_csrf.status_code == 403

    r_bad_pcap = client.post(
        "/api/source/upload",
        files={"file": ("garbage.pcap", b"\x00\xff" * 64)},
    )
    assert r_bad_pcap.status_code == 400
