from __future__ import annotations

from pathlib import Path

from diodeguard.models.gbdt import PurePythonGBDT, extract_dns_linguistic_features
from diodeguard.pipeline import StreamPipeline


def test_pure_python_gbdt_tree_walker() -> None:
    payload = {
        "model_version": "test-v1",
        "feature_names": ["entropy", "length"],
        "baseline": 0.0,
        "threshold": 0.6,
        "trees": [
            [
                {"leaf": False, "f": 0, "t": 3.5, "l": 1, "r": 2, "missing_left": True},
                {"leaf": True, "v": -2.0},
                {"leaf": True, "v": 2.0},
            ]
        ],
    }
    model = PurePythonGBDT(payload)
    flagged_low, p_low = model.predict({"entropy": 2.1, "length": 10})
    flagged_high, p_high = model.predict({"entropy": 4.2, "length": 25})
    assert not flagged_low and p_low < 0.2
    assert flagged_high and p_high > 0.8


def test_dns_linguistic_features_extracts_12_passive_signals() -> None:
    feats = extract_dns_linguistic_features("xkqjz9928malware.com", tranco_perplexity=28.5)
    assert len(feats) == 12
    assert feats["entropy"] > 3.5
    assert feats["digit_ratio"] > 0.0
    assert feats["max_consonant_run"] >= 4
    assert feats["tranco_bigram_perplexity"] == 28.5
    assert "ttl" not in feats  # no fabricated TTL claim


def test_pipeline_cascade_telemetry_tracks_hits_and_bypass() -> None:
    pipe = StreamPipeline()
    # Benign event -> Stage 1 miss -> escalated to Stage 2
    pipe.process(
        {
            "timestamp": "2026-12-21T10:00:00Z",
            "flow_id": "f1",
            "src_ip": "198.51.100.1",
            "dst_ip": "203.0.113.10",
            "dst_port": 443,
            "protocol": "TCP",
            "bytes_out": 500,
            "bytes_in": 1200,
            "event_type": "flow",
        }
    )
    # High-entropy / long DNS tunnel -> Stage 1 hit -> ML bypassed
    pipe.process(
        {
            "timestamp": "2026-12-21T10:00:01Z",
            "flow_id": "f2",
            "src_ip": "198.51.100.2",
            "dst_ip": "203.0.113.53",
            "dst_port": 53,
            "protocol": "UDP",
            "event_type": "dns",
            "query_name": "a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6q7r8s9t0u1v2.evil.example",
            "record_type": "TXT",
            "bytes_out": 120,
            "bytes_in": 80,
        }
    )
    snap = pipe.metrics.snapshot()["cascade"]
    assert snap["stage1_evaluated"] == 2
    assert snap["stage1_hits"] == 1
    assert snap["ml_bypassed"] == 1
    assert snap["stage2_escalated"] == 1
    assert snap["ml_bypass_rate_pct"] == 50.0
    assert snap["stage1_latency_ms_p95"] is not None
