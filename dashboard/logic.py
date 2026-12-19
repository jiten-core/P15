from __future__ import annotations

from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
import time
from pathlib import Path
from typing import Any, Callable, Iterable

from diodeguard.adapters import JSONLAdapter
from diodeguard.pipeline import PipelineConfig, StreamPipeline


def parse_alert_epoch(timestamp: Any) -> float | None:
    if not timestamp:
        return None
    text = str(timestamp).strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


class ReplayController:
    """Synthetic fixture replay state for the dashboard (separate from detectors)."""

    def __init__(
        self,
        fixture_path: str | Path = "data/demo_flows.jsonl",
        *,
        source_id: str = "synthetic-replay",
        suppression_seconds: float = 15.0,
        max_history: int = 2000,
    ):
        self.fixture_path = Path(fixture_path)
        self.source_id = source_id
        self.suppression_seconds = suppression_seconds
        self.max_history = max(1, int(max_history))
        self.events: list[dict[str, Any]] = []
        self.fixture_errors = 0
        self._load_fixture()
        self.pipeline = self._new_pipeline()
        self.index = 0
        self.alerts: list[dict[str, Any]] = []
        self.history: deque[dict[str, Any]] = deque(maxlen=self.max_history)
        self.processing_elapsed_s = 0.0
        self.wall_elapsed_s = 0.0
        self._first_step_time: float | None = None

    def _new_pipeline(self) -> StreamPipeline:
        config = PipelineConfig(
            source_id=self.source_id,
            suppression_seconds=self.suppression_seconds,
        )
        return StreamPipeline(config=config)

    def _load_fixture(self) -> None:
        if not self.fixture_path.exists():
            self.fixture_errors = 1
            return
        adapter = JSONLAdapter(self.fixture_path, source_id=self.source_id)
        self.events = list(adapter.iter_events())
        self.fixture_errors = adapter.parse_errors

    @property
    def total_events(self) -> int:
        return len(self.events)

    @property
    def finished(self) -> bool:
        return self.index >= self.total_events

    def reset(self) -> None:
        self.pipeline = self._new_pipeline()
        self.index = 0
        self.alerts = []
        self.history.clear()
        self.processing_elapsed_s = 0.0
        self.wall_elapsed_s = 0.0
        self._first_step_time = None

    def step(
        self,
        count: int = 1,
        *,
        sleeper: Callable[[float], None] | None = None,
        delay_seconds: float = 0.0,
    ) -> list[dict[str, Any]]:
        """Process up to ``count`` fixture events incrementally."""
        if count < 0:
            raise ValueError("count must be non-negative")
        new_alerts: list[dict[str, Any]] = []
        for _ in range(count):
            if self.finished:
                break
            raw = self.events[self.index]
            self.index += 1
            if self._first_step_time is None:
                self._first_step_time = time.perf_counter()
            started = time.perf_counter()
            emitted = self.pipeline.process_safe(raw)
            elapsed_ms = (time.perf_counter() - started) * 1000
            self.processing_elapsed_s += elapsed_ms / 1000.0
            self.wall_elapsed_s = time.perf_counter() - (self._first_step_time or time.perf_counter())
            self.alerts.extend(emitted)
            new_alerts.extend(emitted)
            self._record_behavior(raw, emitted, elapsed_ms)
            if sleeper is not None and delay_seconds > 0:
                sleeper(delay_seconds)
        return new_alerts

    def _record_behavior(self, raw: dict[str, Any], emitted: list[dict[str, Any]], elapsed_ms: float) -> None:
        event = self.pipeline.last_event
        features = self.pipeline.last_features or {}
        timestamp = getattr(event, "timestamp", None) or raw.get("timestamp")
        epoch = getattr(event, "epoch", None)
        self.history.append({
            "timestamp": timestamp,
            "epoch": epoch,
            "flow_id": getattr(event, "flow_id", None) or raw.get("flow_id"),
            "event_type": getattr(event, "event_type", None) or raw.get("event_type"),
            "bytes_out": getattr(event, "bytes_out", raw.get("bytes_out")),
            "bytes_in": getattr(event, "bytes_in", raw.get("bytes_in")),
            "packets": getattr(event, "packets", raw.get("packets")),
            "dns_query_length": features.get("dns_query_length"),
            "dns_query_entropy": features.get("dns_query_entropy"),
            "source_host_fanout": features.get("source_host_fanout"),
            "source_port_fanout": features.get("source_port_fanout"),
            "pair_interarrival_mean_s": features.get("pair_interarrival_mean_s"),
            "pair_interarrival_cv": features.get("pair_interarrival_cv"),
            "source_entropy": features.get("source_entropy"),
            "window_event_count": features.get("window_event_count"),
            "processing_ms": round(elapsed_ms, 4),
            "alerts": len(emitted),
        })

    def metrics(self) -> dict[str, Any]:
        snapshot = self.pipeline.metrics_snapshot()
        processed = snapshot["processed"]
        eps = processed / self.processing_elapsed_s if self.processing_elapsed_s > 0 else 0.0
        snapshot.update({
            "mode": "replay",
            "source_id": self.source_id,
            "fixture": str(self.fixture_path),
            "fixture_parse_errors": self.fixture_errors,
            "processed_fixture_events": self.index,
            "total_fixture_events": self.total_events,
            "pending_events": max(0, self.total_events - self.index),
            "progress": round(self.index / self.total_events, 4) if self.total_events else 0.0,
            "finished": self.finished,
            "alerts_visible": len(self.alerts),
            "events_per_second": round(eps, 2),
            "processing_elapsed_s": round(self.processing_elapsed_s, 6),
            "wall_elapsed_s": round(self.wall_elapsed_s, 6),
            "last_processing_ms": round(snapshot.get("last_processing_ms", 0.0), 4),
        })
        return snapshot


def filter_alerts(
    alerts: Iterable[dict[str, Any]],
    *,
    threat_classes: Iterable[str] | None = None,
    severities: Iterable[str] | None = None,
    min_confidence: float = 0.0,
    max_confidence: float = 1.0,
    start_epoch: float | None = None,
    end_epoch: float | None = None,
    query: str | None = None,
) -> list[dict[str, Any]]:
    class_filter = set(threat_classes) if threat_classes else None
    severity_filter = set(severities) if severities else None
    needle = (query or "").strip().lower()
    filtered: list[dict[str, Any]] = []
    for alert in alerts:
        if class_filter is not None and alert.get("threat_class") not in class_filter:
            continue
        if severity_filter is not None and alert.get("severity") not in severity_filter:
            continue
        confidence = float(alert.get("confidence", 0.0))
        if confidence < float(min_confidence) or confidence > float(max_confidence):
            continue
        if start_epoch is not None or end_epoch is not None:
            epoch = parse_alert_epoch(alert.get("timestamp"))
            if epoch is None:
                continue
            if start_epoch is not None and epoch < start_epoch:
                continue
            if end_epoch is not None and epoch > end_epoch:
                continue
        if needle:
            haystack = " ".join(str(alert.get(field, "")) for field in (
                "flow_id", "threat_class", "severity", "src_ip", "dst_ip",
                "detector_id", "explanation", "deduplication_key",
            )).lower()
            if needle not in haystack:
                continue
        filtered.append(alert)
    return filtered


def count_by_field(alerts: Iterable[dict[str, Any]], field: str) -> dict[str, int]:
    counter = Counter(str(alert.get(field, "unknown")) for alert in alerts)
    return dict(sorted(counter.items()))


def class_counts(alerts: Iterable[dict[str, Any]]) -> dict[str, int]:
    return count_by_field(alerts, "threat_class")


def severity_counts(alerts: Iterable[dict[str, Any]]) -> dict[str, int]:
    return count_by_field(alerts, "severity")


def timeline_points(alerts: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    points: list[dict[str, Any]] = []
    for alert in alerts:
        points.append({
            "timestamp": alert.get("timestamp"),
            "epoch": parse_alert_epoch(alert.get("timestamp")),
            "threat_class": alert.get("threat_class"),
            "severity": alert.get("severity"),
            "confidence": alert.get("confidence"),
            "flow_id": alert.get("flow_id"),
            "src_ip": alert.get("src_ip"),
            "dst_ip": alert.get("dst_ip"),
            "detector_id": alert.get("detector_id"),
        })
    return points


def rate_series(history: Iterable[dict[str, Any]], bucket_seconds: float = 5.0) -> list[dict[str, Any]]:
    bucket_seconds = max(0.001, float(bucket_seconds))
    buckets: OrderedDict[float, int] = OrderedDict()
    for row in history:
        epoch = row.get("epoch")
        if epoch is None:
            continue
        bucket = float(int(float(epoch) // bucket_seconds) * bucket_seconds)
        buckets[bucket] = buckets.get(bucket, 0) + 1
    return [
        {
            "epoch": epoch,
            "timestamp": datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "events": count,
            "events_per_second": round(count / bucket_seconds, 4),
        }
        for epoch, count in sorted(buckets.items())
    ]


def dns_points(history: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    points = []
    for row in history:
        if row.get("dns_query_length") is None:
            continue
        points.append({
            "timestamp": row.get("timestamp"),
            "flow_id": row.get("flow_id"),
            "query_length": row.get("dns_query_length"),
            "query_entropy": row.get("dns_query_entropy"),
        })
    return points


def fanout_points(history: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    points = []
    for row in history:
        points.append({
            "timestamp": row.get("timestamp"),
            "flow_id": row.get("flow_id"),
            "unique_hosts": row.get("source_host_fanout"),
            "unique_ports": row.get("source_port_fanout"),
        })
    return points


def beacon_points(history: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    points = []
    for row in history:
        mean_gap = row.get("pair_interarrival_mean_s")
        if not mean_gap:
            continue
        points.append({
            "timestamp": row.get("timestamp"),
            "flow_id": row.get("flow_id"),
            "interarrival_mean_s": mean_gap,
            "interarrival_cv": row.get("pair_interarrival_cv"),
        })
    return points


def directional_bytes_points(history: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    points = []
    for row in history:
        points.append({
            "timestamp": row.get("timestamp"),
            "flow_id": row.get("flow_id"),
            "bytes_out": row.get("bytes_out"),
            "bytes_in": row.get("bytes_in"),
        })
    return points
