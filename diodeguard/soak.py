from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
from math import ceil
from pathlib import Path
import tempfile
import time
import tracemalloc
from typing import Any

from .checkpoint import load_pipeline_checkpoint, save_pipeline_checkpoint
from .pipeline import PipelineConfig, StreamPipeline
from .schema import THREAT_CLASSES, validate_alert
from .synthetic import SYNTHETIC_DISCLOSURE, iter_traffic_events

SOAK_VERSION = 1

_SUMMARY_METRIC_KEYS = (
    "processed",
    "accepted",
    "alerts_emitted",
    "alerts_suppressed",
    "malformed",
    "parse_errors",
    "validation_errors",
    "late_dropped",
    "late_accepted",
    "dropped_events",
    "degraded",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _alert_bytes(alert: dict[str, Any]) -> bytes:
    return (
        json.dumps(alert, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        + b"\n"
    )


def _contains_key(value: Any, key: str) -> bool:
    if isinstance(value, dict):
        for name, item in value.items():
            if name == key or _contains_key(item, key):
                return True
    elif isinstance(value, list):
        for item in value:
            if _contains_key(item, key):
                return True
    return False


def _alert_failures(alert: Any) -> list[str]:
    if not isinstance(alert, dict):
        return ["alert is not a JSON object"]
    problems: list[str] = []
    try:
        validate_alert(alert)
    except Exception as exc:  # noqa: BLE001 - collect invariant failure
        problems.append(f"schema validation failed: {exc}")
    if _contains_key(alert, "payload"):
        problems.append("alert contains a forbidden payload field")
    threat_class = alert.get("threat_class")
    if threat_class not in THREAT_CLASSES:
        problems.append(f"unknown threat_class {threat_class!r}")
    evidence = (
        alert.get("evidence_features")
        if isinstance(alert.get("evidence_features"), dict) else {}
    )
    if threat_class == "dga_dns_tunnelling":
        if evidence.get("metadata_only") is not True:
            problems.append("DNS alert evidence missing metadata_only=True")
    if threat_class == "encrypted_session_anomaly":
        if evidence.get("metadata_only") is not True:
            problems.append("TLS alert evidence missing metadata_only=True")
        if evidence.get("payload_decrypted") is not False:
            problems.append("TLS alert evidence missing payload_decrypted=False")
    if "payload_decrypted" in evidence and evidence.get("payload_decrypted") is not False:
        problems.append("alert evidence reports payload_decrypted other than False")
    return problems


def _percentile(sorted_values: list[float], percentile: float) -> float | None:
    if not sorted_values:
        return None
    rank = max(1, ceil((percentile / 100.0) * len(sorted_values)))
    index = min(len(sorted_values) - 1, rank - 1)
    return round(sorted_values[index], 4)


def _summary_metrics(metrics: dict[str, Any]) -> dict[str, Any]:
    return {key: metrics.get(key) for key in _SUMMARY_METRIC_KEYS}


def _state_report(pipeline: StreamPipeline) -> dict[str, Any]:
    stats = pipeline.features.stats()
    dedup = pipeline.deduplicator.stats()
    limits = {
        "max_events": int(pipeline.config.max_events),
        "max_keys": int(pipeline.config.max_keys),
        "max_fanout": int(pipeline.config.max_fanout),
        "max_buffer": int(pipeline.config.max_buffer),
        "max_dns_ngrams": int(pipeline.features.config.dns_ngram_max_keys),
        "max_dedup_keys": int(pipeline.deduplicator.max_keys),
    }
    tracked = {
        "events": int(stats.get("events", 0)),
        "pairs": int(stats.get("pairs", 0)),
        "sources": int(stats.get("sources", 0)),
        "destinations_tracked": int(stats.get("destinations_tracked", 0)),
        "dest_proto": int(stats.get("dest_proto", 0)),
        "dns_clients": int(stats.get("dns_clients", 0)),
        "tls_fingerprints": int(stats.get("tls_fingerprints", 0)),
        "dns_ngrams": int(stats.get("dns_ngrams", 0)),
        "dedup_keys": int(dedup.get("keys", 0)),
        "buffer_items": len(pipeline.buffer),
    }
    evictions = {
        "features_evictions": int(stats.get("evictions", 0)),
        "expired_keys": int(stats.get("expired_keys", 0)),
        "history_evictions": int(stats.get("history_evictions", 0)),
        "ngram_evictions": int(stats.get("ngram_evictions", 0)),
        "dedup_evictions": int(dedup.get("evictions", 0)),
    }
    within_limits = (
        tracked["events"] <= limits["max_events"]
        and tracked["pairs"] <= limits["max_keys"]
        and tracked["sources"] <= limits["max_keys"]
        and tracked["destinations_tracked"] <= limits["max_keys"]
        and tracked["dest_proto"] <= limits["max_keys"]
        and tracked["dns_clients"] <= limits["max_keys"]
        and tracked["tls_fingerprints"] <= limits["max_keys"]
        and tracked["dns_ngrams"] <= limits["max_dns_ngrams"]
        and tracked["dedup_keys"] <= limits["max_dedup_keys"]
        and tracked["buffer_items"] <= limits["max_buffer"]
    )
    return {
        "limits": limits,
        "tracked": tracked,
        "evictions": evictions,
        "within_limits": within_limits,
        "watermark": stats.get("watermark"),
    }


def run_soak(
    total_events: int = 2000,
    *,
    seed: int = 1337,
    max_events: int = 512,
    max_keys: int = 256,
    max_fanout: int = 128,
    restore_at: int | None = None,
    source_id: str = "soak-synthetic",
    suppression_seconds: float = 15.0,
) -> dict[str, Any]:
    """Run a deterministic local soak check on synthetic metadata traffic.

    Measures per-event latency percentiles, tracemalloc memory, bounded state,
    metadata-only alert invariants, and checkpoint save/restore continuity
    against an uninterrupted baseline pipeline. This is a local synthetic
    exercise, not a production capacity or accuracy claim.
    """
    total = int(total_events)
    if total < 2:
        raise ValueError("total_events must be >= 2")
    for name, value in (
        ("max_events", max_events),
        ("max_keys", max_keys),
        ("max_fanout", max_fanout),
    ):
        if int(value) < 1:
            raise ValueError(f"{name} must be >= 1")
    if restore_at is None:
        restore_point = total // 2
    else:
        restore_point = int(restore_at)
    if restore_point < 0 or restore_point > total:
        raise ValueError("restore_at must be between 0 and total_events")

    events = list(iter_traffic_events(total, seed=seed))
    config = PipelineConfig(
        max_events=int(max_events),
        max_keys=int(max_keys),
        max_fanout=int(max_fanout),
        source_id=source_id,
        suppression_seconds=float(suppression_seconds),
    )

    # Uninterrupted baseline for exact continuity comparison.
    baseline_pipeline = StreamPipeline(config=config)
    baseline_hash = hashlib.sha256()
    baseline_by_class: Counter[str] = Counter()
    baseline_alert_count = 0
    for event in events:
        for alert in baseline_pipeline.process_safe(event):
            baseline_alert_count += 1
            baseline_by_class[str(alert.get("threat_class") or "unknown")] += 1
            baseline_hash.update(_alert_bytes(alert))
    baseline_metrics = _summary_metrics(baseline_pipeline.metrics_snapshot())
    baseline_digest = baseline_hash.hexdigest()
    del baseline_pipeline

    # Soak run with checkpoint save/restore at restore_point under tracemalloc.
    pipeline = StreamPipeline(config=config)
    latencies_ms: list[float] = []
    soak_hash = hashlib.sha256()
    soak_by_class: Counter[str] = Counter()
    soak_alert_count = 0
    invariant_alerts_checked = 0
    invariant_failure_count = 0
    invariant_failure_samples: list[str] = []
    payload_violations = 0
    metadata_violations = 0

    def record_problem(problem: str) -> None:
        nonlocal invariant_failure_count
        invariant_failure_count += 1
        if len(invariant_failure_samples) < 20:
            invariant_failure_samples.append(problem)

    def process_slice(slice_events: list[dict[str, Any]]) -> None:
        nonlocal soak_alert_count, invariant_alerts_checked
        nonlocal payload_violations, metadata_violations
        for event in slice_events:
            started_event = time.perf_counter()
            alerts = pipeline.process_safe(event)
            latencies_ms.append((time.perf_counter() - started_event) * 1000.0)
            for alert in alerts:
                soak_alert_count += 1
                soak_by_class[str(alert.get("threat_class") or "unknown")] += 1
                soak_hash.update(_alert_bytes(alert))
                invariant_alerts_checked += 1
                for problem in _alert_failures(alert):
                    record_problem(f"alert invariant: {problem}")
                    if "payload" in problem:
                        payload_violations += 1
                    if "metadata_only" in problem or "payload_decrypted" in problem:
                        metadata_violations += 1

    state_preserved = False
    restored_processed = None
    restored_stream_offset = None
    checkpoint_bytes = None
    checkpoint_saved = False
    restore_error: str | None = None

    tracemalloc.start()
    start_current, _start_peak = tracemalloc.get_traced_memory()
    started = time.perf_counter()
    try:
        process_slice(events[:restore_point])
        pre_features_stats = pipeline.features.stats()
        pre_dedup_stats = pipeline.deduplicator.stats()
        pre_processed = pipeline.metrics.processed
        stream_state = {"soak_restore_at": restore_point}
        with tempfile.TemporaryDirectory(prefix="diodeguard-soak-") as temp_dir:
            checkpoint_path = Path(temp_dir) / "pipeline_checkpoint.json"
            save_pipeline_checkpoint(
                pipeline,
                checkpoint_path,
                stream_offset=restore_point,
                stream_state=stream_state,
            )
            checkpoint_saved = checkpoint_path.exists()
            checkpoint_bytes = checkpoint_path.stat().st_size if checkpoint_saved else None
            restored = load_pipeline_checkpoint(checkpoint_path)
        restored_processed = restored.metrics.processed
        restored_stream_offset = restored.stream_offset
        state_preserved = (
            restored_processed == pre_processed
            and restored.features.stats() == pre_features_stats
            and restored.deduplicator.stats() == pre_dedup_stats
            and restored_stream_offset == restore_point
            and restored.stream_state == stream_state
        )
        pipeline = restored
        process_slice(events[restore_point:])
        elapsed = time.perf_counter() - started
        current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    except Exception as exc:  # noqa: BLE001 - report continuity failure as evidence
        restore_error = f"checkpoint restore failed: {exc}"
        record_problem(restore_error)
        elapsed = time.perf_counter() - started
        current_bytes, peak_bytes = tracemalloc.get_traced_memory()
    finally:
        if tracemalloc.is_tracing():
            tracemalloc.stop()

    soak_digest = soak_hash.hexdigest()
    final_snapshot = pipeline.metrics_snapshot()
    soak_metrics = _summary_metrics(final_snapshot)
    state = _state_report(pipeline)

    digests_match = soak_digest == baseline_digest
    if not digests_match:
        record_problem("restored soak alert digest differs from uninterrupted baseline")
    metrics_match = soak_metrics == baseline_metrics
    if not metrics_match:
        record_problem("restored soak metrics differ from uninterrupted baseline")
    continuity_ok = bool(
        checkpoint_saved
        and state_preserved
        and digests_match
        and metrics_match
        and restored_processed == restore_point
        and soak_alert_count == baseline_alert_count
        and soak_metrics.get("processed") == total
        and not restore_error
    )
    if not state_preserved:
        record_problem("checkpoint did not preserve pipeline state exactly")
    if not state["within_limits"]:
        record_problem("bounded state limits exceeded")
    if soak_metrics.get("processed") != total:
        record_problem(
            f"processed {soak_metrics.get('processed')} events, expected {total}"
        )
    if soak_metrics.get("malformed") or soak_metrics.get("parse_errors"):
        record_problem("malformed/parse errors occurred during soak")
    if soak_metrics.get("degraded"):
        record_problem("pipeline became degraded during soak")
    if soak_metrics.get("dropped_events") or soak_metrics.get("late_dropped"):
        record_problem("events were dropped during soak")

    sorted_latencies = sorted(latencies_ms)
    latency = {
        "samples": len(sorted_latencies),
        "p50": _percentile(sorted_latencies, 50),
        "p95": _percentile(sorted_latencies, 95),
        "p99": _percentile(sorted_latencies, 99),
        "max": round(sorted_latencies[-1], 4) if sorted_latencies else None,
        "mean": (
            round(sum(sorted_latencies) / len(sorted_latencies), 4)
            if sorted_latencies else None
        ),
    }
    invariants_ok = invariant_failure_count == 0
    ok = bool(
        invariants_ok
        and state["within_limits"]
        and continuity_ok
        and not restore_error
    )
    return {
        "soak_version": SOAK_VERSION,
        "generated_at": _utc_now(),
        "synthetic": True,
        "disclosure": (
            SYNTHETIC_DISCLOSURE
            + " Local deterministic soak metrics are not production capacity or accuracy claims."
        ),
        "parameters": {
            "events": total,
            "seed": int(seed),
            "restore_at": restore_point,
            "max_events": int(max_events),
            "max_keys": int(max_keys),
            "max_fanout": int(max_fanout),
            "suppression_seconds": float(suppression_seconds),
            "source_id": source_id,
        },
        "ok": ok,
        "throughput_events_per_second": (
            round(total / elapsed, 3) if elapsed > 0 else None
        ),
        "elapsed_seconds_under_tracemalloc": round(elapsed, 6),
        "latency_ms": latency,
        "memory": {
            "tracemalloc_start_bytes": int(start_current),
            "tracemalloc_current_bytes": int(current_bytes),
            "tracemalloc_peak_bytes": int(peak_bytes),
            "current_kb": round(current_bytes / 1024.0, 2),
            "peak_kb": round(peak_bytes / 1024.0, 2),
        },
        "bounded_state": state,
        "checkpoint": {
            "restore_at": restore_point,
            "saved": checkpoint_saved,
            "bytes": checkpoint_bytes,
            "state_preserved": state_preserved,
            "restored_processed": restored_processed,
            "restored_stream_offset": restored_stream_offset,
            "continuity_ok": continuity_ok,
            "digests_match": digests_match,
            "metrics_match": metrics_match,
            "baseline_alert_digest": baseline_digest,
            "soak_alert_digest": soak_digest,
            "baseline_metrics": baseline_metrics,
            "soak_metrics": soak_metrics,
            "error": restore_error,
        },
        "alerts": {
            "count": soak_alert_count,
            "by_class": dict(sorted(soak_by_class.items())),
            "suppressed": int(final_snapshot.get("alerts_suppressed", 0)),
            "baseline_count": baseline_alert_count,
            "baseline_by_class": dict(sorted(baseline_by_class.items())),
        },
        "invariants": {
            "ok": invariants_ok,
            "alerts_checked": invariant_alerts_checked,
            "failure_count": invariant_failure_count,
            "failure_samples": invariant_failure_samples,
            "passive_only": True,
            "read_only_ingest": True,
            "metadata_only_dns_tls": metadata_violations == 0,
            "no_payload_fields": payload_violations == 0,
            "payload_violations": payload_violations,
            "metadata_violations": metadata_violations,
        },
        "note": (
            "Local deterministic synthetic soak test only; no network activity, "
            "no production capacity guarantee, and no production accuracy claim."
        ),
        "passive_only": True,
    }


__all__ = ["SOAK_VERSION", "run_soak"]
