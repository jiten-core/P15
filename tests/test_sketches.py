from __future__ import annotations

from datetime import datetime, timezone

import pytest

from diodeguard.features import FeatureConfig, RollingFeatures
from diodeguard.schema import normalize_event
from diodeguard.sketches import (
    CountMinSketch,
    LinearCountingSketch,
    estimate_unique,
)


def _ts(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def test_linear_counting_sketch_is_bounded_and_reasonably_accurate():
    sketch = LinearCountingSketch(bits=16384)
    for i in range(200):
        sketch.add(f"198.51.100.{i}")
    estimate = sketch.estimate()
    assert abs(estimate - 200) <= 12
    assert 190 <= sketch.occupied_bits <= 200  # rare bitmap collisions are expected
    assert sketch.memory_bytes() == 2048
    stats = sketch.stats()
    assert stats["kind"] == "linear_counting"
    assert stats["bits"] == 16384
    # Adding many more values cannot grow memory beyond the fixed bitmap.
    for i in range(20000):
        sketch.add(f"unique-{i}")
    assert sketch.memory_bytes() == 2048
    # Linear counting stays finite while the bitmap is not saturated; callers
    # should size bits for the expected cardinality scale.
    assert 15000 <= sketch.estimate() <= 27000
    sketch.clear()
    assert sketch.estimate() == 0.0
    with pytest.raises(ValueError):
        LinearCountingSketch(bits=32)


def test_estimate_unique_uses_exact_sets_until_threshold():
    values = [f"10.0.0.{i}" for i in range(100)]
    exact, is_estimate = estimate_unique(values, threshold=500)
    assert exact == 100
    assert is_estimate is False
    estimated, is_estimate = estimate_unique(values, threshold=10, bits=4096)
    assert is_estimate is True
    assert abs(float(estimated) - 100) <= 8
    # None values are ignored like the exact path.
    assert estimate_unique([None, None, "a"], threshold=5) == (1, False)


def test_count_min_sketch_frequency_estimates_and_bounds():
    sketch = CountMinSketch(width=1024, depth=4)
    for _ in range(120):
        sketch.add("heavy-key")
    for i in range(30):
        sketch.add(f"rare-{i}")
    assert sketch.estimate("heavy-key") >= 120
    assert sketch.estimate("heavy-key") <= 130
    assert sketch.estimate("missing-key") >= 0
    assert sketch.memory_bytes() == 1024 * 4 * 4
    assert sketch.added == 150
    with pytest.raises(ValueError):
        CountMinSketch(width=4)
    with pytest.raises(ValueError):
        CountMinSketch(depth=0)


def test_rolling_features_uses_sketch_only_for_high_cardinality_windows():
    def event(i: int) -> dict:
        return normalize_event({
            "timestamp": _ts(1000.0 + i * 0.1),
            "flow_id": f"f-{i}",
            "src_ip": f"198.51.100.{i}",
            "dst_ip": "203.0.113.10",
            "dst_port": 443,
            "protocol": "TCP",
            "bytes_out": 100,
            "bytes_in": 100,
            "packets": 1,
            "event_type": "flow",
        })

    default_features = RollingFeatures()
    snap = default_features.add(event(0))
    assert snap["unique_sources"] == 1
    assert snap["unique_sources_is_estimate"] is False

    features = RollingFeatures(config=FeatureConfig(sketch_threshold=5, sketch_bits=1024))
    last = None
    for i in range(40):
        last = features.add(event(i))
    assert last is not None
    assert last["unique_sources_is_estimate"] is True
    assert 20 <= float(last["unique_sources"]) <= 60
    window = last["ddos_windows"]["60s"]
    assert window["unique_sources_is_estimate"] is True
    assert 20 <= float(window["unique_sources"]) <= 60
