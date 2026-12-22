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