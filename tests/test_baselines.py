from __future__ import annotations

import json

import pytest

from diodeguard.baselines import BaselineConfig, LinkServiceBaseline
from diodeguard.pipeline import PipelineConfig, StreamPipeline
from diodeguard.schema import normalize_event


def _event(second: int, **overrides) -> dict:
    raw = {
        "timestamp": f"2026-01-01T00:{second // 60:02d}:{second % 60:02d}Z",
        "flow_id": overrides.pop("flow_id", f"b-{second}"),
        "src_ip": "198.51.100.10",
        "dst_ip": "203.0.113.10",
        "src_port": 40000 + second,
        "dst_port": 443,
        "protocol": "TCP",
        "packets": 10,
        "bytes_out": 500,
        "bytes_in": 500,
        "duration_ms": 100,
        "event_type": "flow",
    }
    raw.update(overrides)
    return normalize_event(raw)


def test_link_service_baseline_learns_zscore_and_skips_missing_fields():
    baseline = LinkServiceBaseline(BaselineConfig(min_samples=5))
    for i in range(6):
        result = baseline.observe(_event(
            i * 10, src_ip=f"198.51.100.{20 + i}", bytes_out=500 + (i - 2) * 50,
        ))
        assert result["service_baseline_samples"] == i + 1
        # Missing bytes_in must not be coerced to zero or contribute stats.
    result = baseline.observe(_event(
        70, src_ip="198.51.100.99", bytes_out=60000, bytes_in=None,
    ))
    assert result["service_bytes_out_zscore"] is not None
    assert result["service_bytes_out_zscore"] > 10.0
    assert result["service_bytes_in_zscore"] is None
    assert result["link_bytes_out_zscore"] is None  # new link has no prior samples
    assert result["service_baseline_samples"] == 7
    stats = baseline.stats()
    assert stats["observations"] == 7
    assert stats["links"] == 7
    assert stats["services"] == 1
    assert "payload" not in json.dumps(baseline.to_payload())


def test_baseline_persistence_and_bounded_keys(tmp_path):
    baseline = LinkServiceBaseline(BaselineConfig(min_samples=3, max_keys=2))
    for i in range(4):
        baseline.observe(_event(i * 5, dst_port=1000 + i, protocol="TCP"))
    assert len(baseline.services) <= 2
    assert baseline.evictions >= 2
    assert len(baseline.links) <= 2

    baseline2 = LinkServiceBaseline(BaselineConfig(min_samples=3))
    for i in range(4):
        baseline2.observe(_event(i * 10, src_ip=f"198.51.100.{40 + i}", bytes_out=400 + i * 10))
    path = baseline2.save(tmp_path / "baseline.json")
    restored = LinkServiceBaseline.load(path)
    assert restored.stats()["observations"] == 4
    assert restored.stats()["services"] == 1
    assert restored.stats()["links"] == 4
    before = restored.observe(_event(90, src_ip="198.51.100.200", bytes_out=50000))
    assert before["service_bytes_out_zscore"] is not None
    assert before["service_bytes_out_zscore"] > 5.0
    # Restoring continues training statistics rather than resetting.
    assert restored.stats()["services"] == 1
    assert restored.stats()["links"] == 5

    path.write_text(json.dumps({"version": 99}), encoding="utf-8")
    with pytest.raises(ValueError):
        LinkServiceBaseline.load(path)


def test_pipeline_baseline_integration_triggers_exfil_on_service_spike():
    baseline = LinkServiceBaseline(BaselineConfig(min_samples=5))
    pipeline = StreamPipeline(
        config=PipelineConfig(source_id="baseline-test"),
        baseline=baseline,
    )
    alerts = []
    # Five benign flows from different sources build a service baseline for
    # 203.0.113.10:443/TCP, without building a per-source baseline.
    for i in range(5):
        alerts.extend(pipeline.process(_event(
            i * 20,
            flow_id=f"benign-{i}",
            src_ip=f"198.51.100.{30 + i}",
            bytes_out=500,
            bytes_in=500,
        )))
    assert alerts == []

    # New source, moderate ratio (<8 legacy threshold) but a large service spike.
    spike = pipeline.process(_event(
        300,
        flow_id="spike",
        src_ip="198.51.100.222",
        bytes_out=60000,
        bytes_in=9000,
    ))
    assert len(spike) == 1
    alert = spike[0]
    assert alert["threat_class"] == "data_exfiltration"
    assert alert["evidence_features"]["service_bytes_out_zscore"] > 5.0
    assert alert["evidence_features"]["service_baseline_samples"] >= 5
    assert pipeline.last_features["service_bytes_out_zscore"] > 5.0

    # Without a baseline the same sequence emits no exfiltration alert.
    plain = StreamPipeline(config=PipelineConfig(source_id="baseline-off"))
    plain_alerts = []
    for i in range(5):
        plain_alerts.extend(plain.process(_event(
            i * 20, flow_id=f"plain-{i}", src_ip=f"198.51.100.{60 + i}",
            bytes_out=500, bytes_in=500,
        )))
    plain_alerts.extend(plain.process(_event(
        300, flow_id="plain-spike", src_ip="198.51.100.223",
        bytes_out=60000, bytes_in=9000,
    )))
    assert plain_alerts == []

    enabled = StreamPipeline(config=PipelineConfig(source_id="baseline-enabled", baseline_enabled=True))
    assert enabled.baseline is not None
