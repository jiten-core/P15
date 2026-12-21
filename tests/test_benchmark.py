from __future__ import annotations

import json

import pytest

from diodeguard.benchmark import percentile, run_benchmark


def test_percentile_handles_empty_and_ordered_values():
    assert percentile([], 0.5) == 0.0
    assert percentile([1.0, 2.0, 3.0], 0.5) == 2.0
    assert percentile([1.0, 2.0, 3.0], 0.95) == 3.0


def test_run_benchmark_reports_measured_profile_and_metrics(tmp_path):
    input_path = tmp_path / "bench.jsonl"
    lines = [
        json.dumps({
            "timestamp": "2026-01-01T00:00:00Z", "flow_id": "b1",
            "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1",
            "dst_port": 443, "bytes_out": 200000, "bytes_in": 100,
        }),
        json.dumps({
            "timestamp": "2026-01-01T00:00:10Z", "flow_id": "b2",
            "src_ip": "198.51.100.2", "dst_ip": "203.0.113.2",
            "dst_port": 443, "bytes_out": 500, "bytes_in": 500,
        }),
    ]
    input_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    report = run_benchmark(input_path, source_id="bench-test")
    for key in (
        "events", "alerts", "wall_seconds", "events_per_second",
        "event_processing_latency_ms_p50", "event_processing_latency_ms_p95",
        "event_processing_latency_ms_p99", "event_processing_latency_ms_max",
        "represented_mbps", "cpu_seconds", "peak_memory_kb",
        "input_profile", "pipeline_metrics", "environment", "note",
    ):
        assert key in report
    assert report["events"] == 2
    assert report["alerts"] >= 1
    assert report["events_per_second"] > 0
    assert report["represented_mbps"] is not None
    assert report["represented_mbps"] > 0
    assert report["peak_memory_kb"] > 0
    profile = report["input_profile"]
    assert profile["events"] == 2
    assert profile["capture_duration_s"] == 10.0
    assert profile["total_flow_bytes"] == 201100.0
    assert len(profile["sha256"]) == 64
    assert profile["repeats"] == 1
    assert profile["source_lines"] == 2
    assert profile["dataset_size_bytes"] == input_path.stat().st_size
    assert report["dataset_size_bytes"] == input_path.stat().st_size
    assert report["dataset_events"] == 2
    assert report["environment"]["cpu_count"] is not None
    assert report["pipeline_metrics"]["processed"] == 2
    assert report["timing_measurement"]["method"].startswith("perf_counter")
    assert report["memory_measurement"]["method"].startswith("separate tracemalloc")
    assert report["targets"]["throughput_events_per_second"] == 5000.0
    assert report["targets"]["p95_event_processing_latency_ms"] == 1000.0


def test_run_benchmark_repeats_stream_with_monotonic_offsets():
    lines = [
        json.dumps({
            "timestamp": "2026-01-01T00:00:00Z", "flow_id": "s1",
            "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1",
            "dst_port": 443, "bytes_out": 200000, "bytes_in": 100,
        }),
        json.dumps({
            "timestamp": "2026-01-01T00:00:10Z", "flow_id": "s2",
            "src_ip": "198.51.100.2", "dst_ip": "203.0.113.2",
            "dst_port": 443, "bytes_out": 500, "bytes_in": 500,
        }),
    ]
    report = run_benchmark(lines, repeats=3)
    assert report["events"] == 6
    assert report["dataset_events"] == 6
    profile = report["input_profile"]
    assert profile["repeats"] == 3
    assert profile["source_lines"] == 2
    assert profile["total_lines"] == 6
    assert profile["capture_duration_s"] == 32.0
    assert report["pipeline_metrics"]["processed"] == 6
    assert report["pipeline_metrics"]["malformed"] == 0
    assert report["pipeline_metrics"]["late_dropped"] == 0
    assert "repeated 3x" in report["note"]
    assert report["events_per_second"] > 0
    timing_only = run_benchmark(lines, repeats=2, measure_memory=False)
    assert timing_only["memory_measurement"]["method"] == "disabled"
    assert timing_only["peak_memory_kb"] == 0.0
    with pytest.raises(ValueError):
        run_benchmark(lines, repeats=0)


def test_run_benchmark_handles_malformed_and_missing_capture_span():
    lines = [
        "not json",
        json.dumps({
            "timestamp": "2026-01-01T00:00:00Z", "flow_id": "only",
            "src_ip": "198.51.100.1", "dst_ip": "203.0.113.1",
            "bytes_out": 10, "bytes_in": None,
        }),
        json.dumps({"timestamp": "2026-01-01T00:00:00Z", "flow_id": "nobytes"}),
    ]
    report = run_benchmark(lines)
    assert report["events"] == 2
    assert report["input_profile"]["malformed_lines"] == 1
    assert report["input_profile"]["bytes_missing_events"] == 1
    assert report["represented_mbps"] is None
    assert report["pipeline_metrics"]["malformed"] == 1


def test_run_benchmark_supports_binary_pcap():
    from pathlib import Path

    wire_pcap = Path(__file__).resolve().parents[1] / "data" / "wire_demo.pcap"
    report = run_benchmark(wire_pcap, measure_memory=False)
    assert report["events"] == 71
    assert report["events_per_second"] > 0
    assert report["pipeline_metrics"]["malformed"] == 0
