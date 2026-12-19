from __future__ import annotations

from datetime import datetime, timezone
import platform
import sys
import time
import tracemalloc
from typing import Any

from .pipeline import BoundedEventBuffer, PipelineConfig, StreamPipeline
from .synthetic import iter_traffic_events


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def run_stress_benchmark(
    total_events: int = 5000,
    *,
    buffer_capacity: int = 64,
    seed: int = 1337,
    max_events: int = 512,
    max_keys: int = 256,
    max_events_global: int = 5000,
) -> dict[str, Any]:
    """Exercise overload drop accounting and bounded state on synthetic traffic.

    This is a local deterministic stress exercise on synthetic metadata; it
    does not claim production capacity guarantees.
    """
    total = max(1, int(total_events))
    capacity = max(1, int(buffer_capacity))
    events = list(iter_traffic_events(total, seed=seed))

    # Overload path: push into a bounded FIFO without draining, then drain.
    buffer = BoundedEventBuffer(capacity=capacity)
    overload_pipeline = StreamPipeline(config=PipelineConfig(max_buffer=capacity))
    offered = min(total, max(capacity * 4, 64))
    for event in events[:offered]:
        overload_pipeline.enqueue(event)
    overload_state_after_push = {
        "offered": overload_pipeline.buffer.pushed,
        "buffered": len(overload_pipeline.buffer),
        "dropped": overload_pipeline.buffer.dropped,
        "pipeline_dropped_events": overload_pipeline.metrics.dropped_events,
        "degraded": overload_pipeline.metrics.degraded,
        "queue_depth": overload_pipeline.metrics.queue_depth,
    }
    drained_alerts = 0
    for alert in overload_pipeline.drain_buffer():
        drained_alerts += 1
    overload_state_after_drain = {
        "queue_depth": overload_pipeline.metrics.queue_depth,
        "buffered": len(overload_pipeline.buffer),
        "processed": overload_pipeline.metrics.processed,
        "alerts": drained_alerts,
        "degraded": overload_pipeline.metrics.degraded,
    }
    assert overload_state_after_push["buffered"] <= capacity
    assert overload_state_after_push["dropped"] == max(0, offered - capacity)

    # Bounded state path on a long synthetic stream, measured under tracemalloc.
    pipeline = StreamPipeline(config=PipelineConfig(
        max_events=max_events,
        max_keys=max_keys,
        max_fanout=min(128, max_keys),
        source_id="stress-synthetic",
    ))
    tracemalloc.start()
    started = time.perf_counter()
    alerts = 0
    for event in events:
        alerts += len(pipeline.process_safe(event))
    elapsed = time.perf_counter() - started
    current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    stats = pipeline.features.stats()
    limits_ok = (
        stats["events"] <= max_events
        and stats["pairs"] <= max_keys
        and stats["sources"] <= max_keys
        and stats["dest_proto"] <= max_keys
        and stats["dns_clients"] <= max_keys
        and stats["tls_fingerprints"] <= max_keys
        and stats["dns_ngrams"] <= pipeline.features.config.dns_ngram_max_keys
    )
    return {
        "generated_at": _utc_now(),
        "synthetic": True,
        "events": len(events),
        "overload": {
            "capacity": capacity,
            "after_push": overload_state_after_push,
            "after_drain": overload_state_after_drain,
        },
        "bounded_state": {
            "limits": {
                "max_events": max_events,
                "max_keys": max_keys,
                "max_dns_ngrams": pipeline.features.config.dns_ngram_max_keys,
            },
            "tracked": {
                "events": stats["events"],
                "pairs": stats["pairs"],
                "sources": stats["sources"],
                "destinations_tracked": stats["destinations_tracked"],
                "dest_proto": stats["dest_proto"],
                "dns_clients": stats["dns_clients"],
                "tls_fingerprints": stats["tls_fingerprints"],
                "dns_ngrams": stats["dns_ngrams"],
                "evictions": stats["evictions"],
                "expired_keys": stats["expired_keys"],
                "history_evictions": stats["history_evictions"],
            },
            "within_limits": limits_ok,
        },
        "processing": {
            "events": pipeline.metrics.processed,
            "alerts": alerts,
            "degraded": pipeline.metrics.degraded,
            "wall_seconds_under_tracemalloc": round(elapsed, 6),
            "peak_memory_kb": round(peak_bytes / 1024, 2),
            "current_memory_kb": round(current_bytes / 1024, 2),
            "metrics": pipeline.metrics_snapshot(),
        },
        "environment": {
            "python": sys.version.split()[0],
            "platform": platform.platform(),
            "machine": platform.machine(),
            "cpu_count": __import__("os").cpu_count(),
        },
        "note": (
            "Local deterministic synthetic stress test; demonstrates bounded "
            "state/drop accounting and is not a production capacity guarantee."
        ),
    }
