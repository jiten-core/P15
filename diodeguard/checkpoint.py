from __future__ import annotations

from dataclasses import asdict, fields, is_dataclass
from datetime import datetime, timezone
import json
import os
from pathlib import Path
from typing import Any

from .alerts import AlertDeduplicator
from .baselines import LinkServiceBaseline
from .features import RollingFeatures, feature_config_from_dict
from .pipeline import PipelineConfig, PipelineMetrics, StreamPipeline

CHECKPOINT_VERSION = 1
_SUPPORTED_PIPELINE_FIELDS = {field.name for field in fields(PipelineConfig)}
_SUPPORTED_METRIC_FIELDS = {field.name for field in fields(PipelineMetrics)}


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _pipeline_config_from_dict(payload: dict[str, Any]) -> PipelineConfig:
    values = {
        key: value
        for key, value in (payload or {}).items()
        if key in _SUPPORTED_PIPELINE_FIELDS
    }
    for name in ("max_events", "max_keys", "max_fanout", "max_buffer"):
        if name in values:
            values[name] = int(values[name])
    for name in ("suppression_seconds", "max_lateness_seconds", "ttl_seconds"):
        if name in values:
            values[name] = float(values[name])
    if "baseline_enabled" in values:
        values["baseline_enabled"] = bool(values["baseline_enabled"])
    if "source_id" in values:
        values["source_id"] = str(values["source_id"])
    return PipelineConfig(**values)


def _metrics_from_dict(payload: dict[str, Any]) -> PipelineMetrics:
    values = {
        key: value
        for key, value in (payload or {}).items()
        if key in _SUPPORTED_METRIC_FIELDS
    }
    if "error_samples" in values:
        values["error_samples"] = [str(item) for item in (values.get("error_samples") or [])][:10]
    for name in (
        "processed", "accepted", "alerts_emitted", "alerts_suppressed",
        "malformed", "parse_errors", "validation_errors", "late_dropped",
        "late_accepted", "dropped_events", "queue_depth",
    ):
        if name in values:
            values[name] = int(values[name])
    for name in ("last_processing_ms", "total_processing_ms"):
        if name in values:
            values[name] = float(values[name])
    if "degraded" in values:
        values["degraded"] = bool(values["degraded"])
    if "last_event_epoch" in values and values["last_event_epoch"] is not None:
        values["last_event_epoch"] = float(values["last_event_epoch"])
    if "last_error" in values and values["last_error"] is not None:
        values["last_error"] = str(values["last_error"])
    return PipelineMetrics(**values)


def _buffer_item_to_json(item: Any) -> Any:
    if is_dataclass(item) and not isinstance(item, type):
        return asdict(item)
    if hasattr(item, "to_dict"):
        try:
            return item.to_dict()
        except Exception:
            pass
    return item


def pipeline_to_payload(
    pipeline: StreamPipeline,
    *,
    stream_offset: int | None = None,
    stream_state: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Serialize pipeline configuration and bounded state for restart."""
    buffer_items: list[Any] = []
    skipped_buffer_items = 0
    for item in pipeline.buffer.snapshot_items():
        candidate = _buffer_item_to_json(item)
        try:
            json.dumps(candidate)
        except (TypeError, ValueError):
            skipped_buffer_items += 1
            continue
        buffer_items.append(candidate)
    payload: dict[str, Any] = {
        "version": CHECKPOINT_VERSION,
        "saved_at": _utc_now(),
        "config": asdict(pipeline.config),
        "features": pipeline.features.to_payload(),
        "deduplicator": pipeline.deduplicator.to_payload(),
        "metrics": asdict(pipeline.metrics),
        "baseline": (
            pipeline.baseline.to_payload()
            if pipeline.baseline is not None else None
        ),
        "buffer": {
            "capacity": pipeline.buffer.capacity,
            "items": buffer_items,
            "pushed": pipeline.buffer.pushed,
            "dropped": pipeline.buffer.dropped,
            "skipped_unsafe_items": skipped_buffer_items,
        },
        "last_event": (
            pipeline.last_event.to_dict()
            if pipeline.last_event is not None else None
        ),
        "last_features": pipeline.last_features,
        "stream_offset": (
            stream_offset if stream_offset is not None
            else getattr(pipeline, "stream_offset", None)
        ),
        "stream_state": (
            dict(stream_state) if stream_state is not None
            else dict(getattr(pipeline, "stream_state", {}) or {})
        ),
    }
    return payload


def pipeline_from_payload(payload: dict[str, Any]) -> StreamPipeline:
    version = payload.get("version")
    if version != CHECKPOINT_VERSION:
        raise ValueError(f"unsupported pipeline checkpoint version: {version!r}")
    config = _pipeline_config_from_dict(payload.get("config") or {})
    features_payload = payload.get("features")
    if not isinstance(features_payload, dict):
        raise ValueError("checkpoint features state is required")
    feature_config = feature_config_from_dict(features_payload.get("config"))
    dedup = AlertDeduplicator.from_payload(payload.get("deduplicator") or {})
    baseline_payload = payload.get("baseline")
    baseline = (
        LinkServiceBaseline.from_payload(baseline_payload)
        if isinstance(baseline_payload, dict) else None
    )
    pipeline = StreamPipeline(
        config=config,
        feature_config=feature_config,
        deduplicator=dedup,
        baseline=baseline,
    )
    pipeline.features = RollingFeatures.from_payload(features_payload)
    if "metrics" in payload:
        pipeline.metrics = _metrics_from_dict(payload.get("metrics") or {})
    buffer_payload = payload.get("buffer") or {}
    items = buffer_payload.get("items") or []
    capacity = int(buffer_payload.get("capacity", pipeline.buffer.capacity))
    if capacity >= 1:
        pipeline.buffer.capacity = capacity
    for item in items:
        pipeline.buffer.put(item)
    pipeline.buffer.pushed = int(buffer_payload.get("pushed", pipeline.buffer.pushed))
    pipeline.buffer.dropped = int(buffer_payload.get("dropped", pipeline.buffer.dropped))
    last_event = payload.get("last_event")
    if isinstance(last_event, dict):
        from .schema import normalize_event
        try:
            pipeline.last_event = normalize_event(last_event)
        except ValueError:
            pipeline.last_event = None
    last_features = payload.get("last_features")
    pipeline.last_features = dict(last_features) if isinstance(last_features, dict) else None
    stream_offset = payload.get("stream_offset")
    pipeline.stream_offset = int(stream_offset) if stream_offset is not None else None
    stream_state = payload.get("stream_state")
    pipeline.stream_state = dict(stream_state) if isinstance(stream_state, dict) else {}
    return pipeline


def save_pipeline_checkpoint(
    pipeline: StreamPipeline,
    path: str | Path,
    *,
    stream_offset: int | None = None,
    stream_state: dict[str, Any] | None = None,
) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = pipeline_to_payload(
        pipeline, stream_offset=stream_offset, stream_state=stream_state
    )
    temp = output.with_name(output.name + ".tmp")
    temp.write_text(
        json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n",
        encoding="utf-8",
    )
    os.replace(temp, output)
    return output


def load_pipeline_checkpoint(path: str | Path) -> StreamPipeline:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("pipeline checkpoint must be a JSON object")
    return pipeline_from_payload(payload)


def load_pipeline_checkpoint_metadata(path: str | Path) -> dict[str, Any]:
    """Return checkpoint metadata without reconstructing the pipeline."""
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or payload.get("version") != CHECKPOINT_VERSION:
        raise ValueError("unsupported pipeline checkpoint")
    return {
        "saved_at": payload.get("saved_at"),
        "stream_offset": payload.get("stream_offset"),
        "stream_state": payload.get("stream_state") or {},
        "config": payload.get("config") or {},
        "metrics": payload.get("metrics") or {},
    }
