from __future__ import annotations

import pytest

from diodeguard.pipeline import StreamPipeline
from diodeguard.policy import (
    AllowlistPolicy,
    append_feedback,
    latest_feedback_map,
    load_feedback,
)


def test_allowlist_policy_tags_without_dropping():
    policy = AllowlistPolicy.from_dict({
        "cidrs": ["2001:4860:4844::/48", "10.0.0.0/8"],
        "domains": ["internal.corp"],
        "ports": [123],
        "ja4s": ["t13d010200_aabb_ccdd"],
    })
    alerts = [
        {"threat_class": "ddos", "src_ip": "198.51.100.1", "dst_ip": "2001:4860:4844:400::"},
        {"threat_class": "dga_dns_tunnelling", "evidence_features": {"query_name": "a.internal.corp"}},
        {"threat_class": "encrypted_session_anomaly", "evidence_features": {"tls_ja4": "t13d010200_aabb_ccdd"}},
        {"threat_class": "c2_beaconing", "src_ip": "198.51.100.9", "dst_ip": "203.0.113.9"},
    ]
    tagged = policy.apply_to_alerts(alerts)
    assert len(tagged) == 4
    assert tagged[0]["policy_status"] == "suppressed_by_policy"
    assert "cidr:dst_ip=" in tagged[0]["policy_reason"]
    assert tagged[1]["policy_status"] == "suppressed_by_policy"
    assert tagged[1]["policy_reason"] == "domain:internal.corp"
    assert tagged[2]["policy_status"] == "suppressed_by_policy"
    assert tagged[2]["policy_reason"] == "ja4:t13d010200_aabb_ccdd"
    assert tagged[3]["policy_status"] == "active"
    assert tagged[3]["policy_reason"] is None


def test_feedback_store_appends_and_tracks_latest_label(tmp_path):
    store = tmp_path / "feedback.jsonl"
    alert = {"deduplication_key": "abc123", "flow_id": "f-1", "threat_class": "ddos", "severity": "high"}
    append_feedback(store, alert=alert, label="acknowledged", note="investigating")
    append_feedback(store, alert=alert, label="false_positive", note="expected CDN download")

    rows = load_feedback(store)
    assert len(rows) == 2
    latest = latest_feedback_map(store)
    assert latest["abc123"]["label"] == "false_positive"
    assert latest["abc123"]["note"] == "expected CDN download"

    with pytest.raises(ValueError):
        append_feedback(store, alert=alert, label="not_a_label")


def test_ddos_suppresses_high_rate_single_source_tcp_non_syn_download():
    p = StreamPipeline()
    alerts = []
    for i in range(120):
        ms = i * 8
        alerts.extend(p.process({
            "timestamp": f"2026-12-20T09:30:58.{ms:03d}Z",
            "flow_id": f"cdn-{i}",
            "src_ip": "198.51.100.42",
            "dst_ip": "203.0.113.42",
            "src_port": 54321,
            "dst_port": 443,
            "protocol": "TCP",
            "bytes_out": 1400,
            "packets": 1,
            "syn": False,
        }))
    assert [a for a in alerts if a["threat_class"] == "ddos"] == []
