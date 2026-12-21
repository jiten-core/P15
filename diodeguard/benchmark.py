from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import json
import os
import platform
from pathlib import Path
import sys
import time
import tracemalloc
from typing import Any, Iterable

from .pipeline import PipelineConfig, StreamPipeline

THROUGHPUT_TARGET_EVENTS_PER_SEC = 5000.0
P95_LATENCY_TARGET_MS = 1000.0


def percentile(values: list[float], p: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * p))))
    return ordered[index]


def _event_epoch(event: dict[str, Any]) -> float | None:
    if "epoch" in event:
        try:
            return float(event["epoch"])
        except (TypeError, ValueError):
            pass
    timestamp = event.get("timestamp")
    if not timestamp:
        return None
    try:
        text = str(timestamp).strip()
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        dt = datetime.fromisoformat(text)
        return dt.timestamp()
    except ValueError:
        return None


def _capture_bounds(epochs: list[float]) -> tuple[str | None, str | None]:
    if not epochs:
        return None, None
    low = datetime.fromtimestamp(min(epochs), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    high = datetime.fromtimestamp(max(epochs), tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return low, high


def _shift_line_timestamp(line: str, offset_seconds: float) -> str:
    try:
        event = json.loads(line)
    except (json.JSONDecodeError, TypeError):
        return line
    if not isinstance(event, dict):
        return line
    timestamp = event.get("timestamp")
    if timestamp is None:
        return line
    epoch = _event_epoch(event)
    if epoch is None:
        return line
    shifted = epoch + offset_seconds
    if "." in str(timestamp):
        text = datetime.fromtimestamp(shifted, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%f"
        )[:-3] + "Z"
    else:
        text = datetime.fromtimestamp(shifted, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )
    event["timestamp"] = text
    return json.dumps(event, separators=(",", ":"))


def _expand_replay_lines(lines: list[str], repeats: int) -> list[str]:
    if repeats <= 1:
        return list(lines)
    epochs: list[float] = []
    for line in lines:
        if not str(line).strip():
            continue
        try:
            event = json.loads(line)
        except (json.JSONDecodeError, TypeError):
            continue
        if isinstance(event, dict):
            epoch = _event_epoch(event)
            if epoch is not None:
                epochs.append(epoch)
    span = (max(epochs) - min(epochs)) if len(epochs) > 1 else 0.0
    shift = max(1.0, span + 1.0)
    expanded: list[str] = []
    for repeat in range(repeats):
        offset = repeat * shift
        if offset == 0.0:
            expanded.extend(lines)
        else:
            expanded.extend(_shift_line_timestamp(line, offset) for line in lines)
    return expanded


def _timed_replay(lines: list[str], config: PipelineConfig) -> dict[str, Any]:
    """Timed replay without tracemalloc instrumentation overhead."""
    pipeline = StreamPipeline(config=config)
    latencies_ms: list[float] = []
    events = alerts = 0
    bytes_total = 0.0
    bytes_missing_events = 0
    capture_times: list[float] = []
    malformed_lines = 0
    cpu_start = time.process_time()
    start = time.perf_counter()
    for line in lines:
        if not str(line).strip():
            continue
        item_start = time.perf_counter()
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            malformed_lines += 1
            pipeline.metrics.record_error("malformed JSON", parse=True)
            continue
        if not isinstance(event, dict):
            malformed_lines += 1
            pipeline.metrics.record_error("event is not a JSON object", parse=True)
            continue
        epoch = _event_epoch(event)
        if epoch is not None:
            capture_times.append(epoch)
        has_bytes = False
        for field in ("bytes_out", "bytes_in"):
            value = event.get(field)
            if value is not None:
                try:
                    bytes_total += float(value)
                    has_bytes = True
                except (TypeError, ValueError):
                    pass
        if not has_bytes:
            bytes_missing_events += 1
        emitted = pipeline.process_safe(event)
        alerts += len(emitted)
        latencies_ms.append((time.perf_counter() - item_start) * 1000)
        events += 1
    elapsed = time.perf_counter() - start
    cpu_seconds = time.process_time() - cpu_start
    return {
        "pipeline": pipeline,
        "latencies_ms": latencies_ms,
        "events": events,
        "alerts": alerts,
        "bytes_total": bytes_total,
        "bytes_missing_events": bytes_missing_events,
        "capture_times": capture_times,
        "malformed_lines": malformed_lines,
        "elapsed": elapsed,
        "cpu_seconds": cpu_seconds,
    }


def _memory_replay(lines: list[str], config: PipelineConfig) -> dict[str, float]:
    """Separate pass under tracemalloc to observe peak Python memory."""
    pipeline = StreamPipeline(config=config)
    tracemalloc.start()
    start = time.perf_counter()
    for line in lines:
        if not str(line).strip():
            continue
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            pipeline.metrics.record_error("malformed JSON", parse=True)
            continue
        if not isinstance(event, dict):
            pipeline.metrics.record_error("event is not a JSON object", parse=True)
            continue
        pipeline.process_safe(event)
    elapsed = time.perf_counter() - start
    current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    return {
        "peak_memory_kb": round(peak_bytes / 1024, 2),
        "current_memory_kb": round(current_bytes / 1024, 2),
        "wall_seconds": round(elapsed, 6),
    }


def run_benchmark(
    source: str | Path | Iterable[str],
    *,
    source_id: str = "benchmark-replay",
    pipeline_config: PipelineConfig | None = None,
    repeats: int = 1,
    measure_memory: bool = True,
) -> dict[str, Any]:
    """Measure deterministic local replay performance without claiming production guarantees.

    Throughput and latency are measured in an uninstrumented pass. Peak Python
    memory is measured in a separate tracemalloc pass so instrumentation overhead
    does not distort throughput numbers.
    """
    if int(repeats) < 1:
        raise ValueError("repeats must be >= 1")
    repeats = int(repeats)
    if isinstance(source, (str, Path)):
        path = Path(source)
        if not path.exists():
            raise FileNotFoundError(f"benchmark input does not exist: {path}")
        raw_bytes = path.read_bytes()
        digest = hashlib.sha256(raw_bytes).hexdigest()
        dataset_size_bytes = len(raw_bytes)
        input_label = str(path)
        from .adapters import create_adapter, detect_adapter_format

        detected_format = detect_adapter_format(path)
        if detected_format == "jsonl":
            source_lines = raw_bytes.decode("utf-8").splitlines()
        else:
            source_lines = [
                json.dumps(ev, separators=(",", ":"))
                for ev in create_adapter(path, source_id=source_id).iter_events()
            ]
    else:
        source_lines = list(source)
        encoded_source = "\n".join(str(line) for line in source_lines).encode("utf-8")
        digest = hashlib.sha256(encoded_source).hexdigest()
        dataset_size_bytes = len(encoded_source)
        input_label = "<in-memory>"
    source_line_count = len(source_lines)
    lines = _expand_replay_lines(source_lines, repeats)
    replay_stream_bytes = len("\n".join(str(line) for line in lines).encode("utf-8"))

    config = pipeline_config or PipelineConfig(source_id=source_id)
    timed = _timed_replay(lines, config)
    pipeline: StreamPipeline = timed["pipeline"]
    elapsed = timed["elapsed"]
    cpu_seconds = timed["cpu_seconds"]
    latencies_ms = timed["latencies_ms"]
    capture_times = timed["capture_times"]

    memory: dict[str, float] | None = None
    if measure_memory:
        memory = _memory_replay(lines, config)
        peak_memory_kb = memory["peak_memory_kb"]
    else:
        peak_memory_kb = 0.0

    capture_duration = (
        max(capture_times) - min(capture_times) if len(capture_times) > 1 else 0.0
    )
    capture_start, capture_end = _capture_bounds(capture_times)
    input_profile = {
        "source": input_label,
        "sha256": digest,
        "source_lines": source_line_count,
        "repeats": repeats,
        "total_lines": len(lines),
        "events": timed["events"],
        "malformed_lines": timed["malformed_lines"],
        "bytes_missing_events": timed["bytes_missing_events"],
        "total_flow_bytes": round(timed["bytes_total"], 3),
        "dataset_size_bytes": dataset_size_bytes,
        "replay_stream_bytes": replay_stream_bytes,
        "capture_start": capture_start,
        "capture_end": capture_end,
        "capture_duration_s": round(capture_duration, 6),
    }
    note = (
        "Local replay benchmark; results are specific to this machine and corpus "
        "and are not a production throughput guarantee."
    )
    if repeats > 1:
        note += (
            f" Input stream was repeated {repeats}x with monotonic timestamp offsets "
            "to measure sustained local replay."
        )
    events_per_second = (
        round(timed["events"] / elapsed, 2) if elapsed > 0 else 0.0
    )
    p95_ms = round(percentile(latencies_ms, 0.95), 4)
    targets = {
        "throughput_events_per_second": THROUGHPUT_TARGET_EVENTS_PER_SEC,
        "p95_event_processing_latency_ms": P95_LATENCY_TARGET_MS,
        "measured_events_per_second": events_per_second,
        "measured_p95_event_processing_latency_ms": p95_ms,
        "meets_throughput_target": events_per_second >= THROUGHPUT_TARGET_EVENTS_PER_SEC,
        "meets_p95_latency_target": p95_ms < P95_LATENCY_TARGET_MS,
        "note": "Prototype PRD targets; not a deployment guarantee.",
    }
    report: dict[str, Any] = {
        "events": timed["events"],
        "alerts": timed["alerts"],
        "dataset_events": timed["events"],
        "dataset_size_bytes": dataset_size_bytes,
        "wall_seconds": round(elapsed, 6),
        "events_per_second": events_per_second,
        "event_processing_latency_ms_p50": round(percentile(latencies_ms, 0.50), 4),
        "event_processing_latency_ms_p95": p95_ms,
        "event_processing_latency_ms_p99": round(percentile(latencies_ms, 0.99), 4),
        "event_processing_latency_ms_max": round(max(latencies_ms), 4) if latencies_ms else 0.0,
        "represented_mbps": round(
            timed["bytes_total"] * 8 / capture_duration / 1_000_000, 4
        ) if capture_duration > 0 else None,
        "cpu_seconds": round(cpu_seconds, 6),
        "cpu_percent_of_wall": round(cpu_seconds / elapsed * 100, 2) if elapsed > 0 else 0.0,
        "peak_memory_kb": peak_memory_kb,
        "memory_measurement": (
            {
                "method": "separate tracemalloc pass (not used for throughput timing)",
                **memory,
            }
            if memory is not None
            else {
                "method": "disabled",
                "peak_memory_kb": 0.0,
            }
        ),
        "timing_measurement": {
            "method": "perf_counter replay without tracemalloc",
            "wall_seconds": round(elapsed, 6),
        },
        "targets": targets,
        "input_profile": input_profile,
        "pipeline_metrics": pipeline.metrics_snapshot(),
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
            "processor": platform.processor(),
            "cpu_count": os.cpu_count(),
        },
        "note": note,
    }
    return report
