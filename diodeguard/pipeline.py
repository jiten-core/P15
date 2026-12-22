from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field, replace
import json
import time
from typing import Any, Iterable, Iterator

from .alerts import AlertDeduplicator
from .baselines import LinkServiceBaseline
from .detectors import Detection, evaluate_detectors
from .features import FeatureConfig, RollingFeatures
from .schema import (
    CONFIDENCE_SEMANTICS,
    Alert,
    EventValidationError,
    NormalizedEvent,
    SCHEMA_VERSION,
    format_epoch,
    make_deduplication_key,
    normalize_event,
    validate_alert,
)


@dataclass
class PipelineConfig:
    max_events: int = 5000
    max_keys: int = 4096
    max_fanout: int = 512
    source_id: str = "jsonl-replay"
    suppression_seconds: float = 15.0
    max_lateness_seconds: float = 300.0
    ttl_seconds: float = 1800.0
    max_buffer: int = 10000
    baseline_enabled: bool = False
    detection_profile: str = "standard"
    sensitivity_profile: str | None = None

    def __post_init__(self) -> None:
        if self.sensitivity_profile is not None:
            self.detection_profile = str(self.sensitivity_profile)
        else:
            self.sensitivity_profile = str(self.detection_profile)


@dataclass
class PipelineMetrics:
    processed: int = 0
    accepted: int = 0
    alerts_emitted: int = 0
    alerts_suppressed: int = 0
    malformed: int = 0
    parse_errors: int = 0
    validation_errors: int = 0
    late_dropped: int = 0
    late_accepted: int = 0
    dropped_events: int = 0
    queue_depth: int = 0
    last_event_epoch: float | None = None
    last_processing_ms: float = 0.0
    total_processing_ms: float = 0.0
    degraded: bool = False
    last_error: str | None = None
    error_samples: list[str] = field(default_factory=list)
    # Two-stage cascade telemetry (real measured counts & latencies, zero mock values).
    stage1_evaluated: int = 0
    stage1_hits: int = 0
    ml_bypassed: int = 0
    stage2_escalated: int = 0
    stage2_flagged: int = 0
    _stage1_ms: list[float] = field(default_factory=list)
    _stage2_ms: list[float] = field(default_factory=list)

    @staticmethod
    def _pct(samples: list[float], q: float) -> float | None:
        if not samples:
            return None
        ordered = sorted(samples)
        idx = min(len(ordered) - 1, max(0, int(round(q * (len(ordered) - 1)))))
        return round(float(ordered[idx]), 4)

    def cascade_snapshot(self) -> dict[str, Any]:
        bypass_pct = (
            round(self.ml_bypassed * 100.0 / self.stage1_evaluated, 2)
            if self.stage1_evaluated > 0
            else 0.0
        )
        return {
            "stage1_evaluated": self.stage1_evaluated,
            "stage1_hits": self.stage1_hits,
            "ml_bypassed": self.ml_bypassed,
            "stage2_escalated": self.stage2_escalated,
            "stage2_flagged": self.stage2_flagged,
            "ml_bypass_rate_pct": bypass_pct,
            "stage1_latency_ms_p50": self._pct(self._stage1_ms, 0.50),
            "stage1_latency_ms_p95": self._pct(self._stage1_ms, 0.95),
            "stage2_latency_ms_p50": self._pct(self._stage2_ms, 0.50),
            "stage2_latency_ms_p95": self._pct(self._stage2_ms, 0.95),
        }

    def record_error(self, message: str, *, parse: bool = False) -> None:
        self.malformed += 1
        if parse:
            self.parse_errors += 1
        else:
            self.validation_errors += 1
        self.degraded = True
        self.last_error = message
        if len(self.error_samples) < 10:
            self.error_samples.append(message)

    def snapshot(self, *, features_stats: dict[str, Any] | None = None,
                 dedup_stats: dict[str, Any] | None = None) -> dict[str, Any]:
        data = {
            "processed": self.processed,
            "accepted": self.accepted,
            "alerts_emitted": self.alerts_emitted,
            "alerts_suppressed": self.alerts_suppressed,
            "malformed": self.malformed,
            "parse_errors": self.parse_errors,
            "validation_errors": self.validation_errors,
            "late_dropped": self.late_dropped,
            "late_accepted": self.late_accepted,
            "dropped_events": self.dropped_events,
            "queue_depth": self.queue_depth,
            "last_event_epoch": self.last_event_epoch,
            "last_processing_ms": round(self.last_processing_ms, 4),
            "total_processing_ms": round(self.total_processing_ms, 4),
            "degraded": self.degraded,
            "last_error": self.last_error,
            "error_samples": list(self.error_samples),
            "cascade": self.cascade_snapshot(),
        }
        if features_stats is not None:
            data["features"] = features_stats
        if dedup_stats is not None:
            data["deduplication"] = dedup_stats
        return data


class BoundedEventBuffer:
    """Bounded FIFO with explicit drop accounting for overload/backpressure."""

    def __init__(self, capacity: int = 10000):
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        self.capacity = capacity
        self._items: deque[Any] = deque()
        self.dropped = 0
        self.pushed = 0

    def put(self, item: Any) -> bool:
        self.pushed += 1
        if len(self._items) >= self.capacity:
            self.dropped += 1
            return False
        self._items.append(item)
        return True

    def get(self) -> Any | None:
        return self._items.popleft() if self._items else None

    def snapshot_items(self) -> list[Any]:
        """Return a shallow copy of pending items without mutating the queue."""
        return list(self._items)

    def drain(self) -> list[Any]:
        items = list(self._items)
        self._items.clear()
        return items

    def __len__(self) -> int:
        return len(self._items)

    @property
    def degraded(self) -> bool:
        return self.dropped > 0


class StreamPipeline:
    def __init__(
        self,
        max_events: int = 5000,
        *,
        config: PipelineConfig | None = None,
        feature_config: FeatureConfig | None = None,
        deduplicator: AlertDeduplicator | None = None,
        baseline: LinkServiceBaseline | None = None,
    ):
        self.config = config or PipelineConfig(max_events=max_events)
        if config is None and max_events != 5000:
            self.config.max_events = max_events
        feature_cfg = feature_config or FeatureConfig(
            max_events=self.config.max_events,
            max_keys=self.config.max_keys,
            max_fanout=self.config.max_fanout,
            ttl_seconds=self.config.ttl_seconds,
            max_lateness_seconds=self.config.max_lateness_seconds,
        )
        self.features = RollingFeatures(config=feature_cfg)
        self.deduplicator = deduplicator or AlertDeduplicator(
            window_seconds=self.config.suppression_seconds
        )
        self.baseline = baseline
        if self.baseline is None and self.config.baseline_enabled:
            self.baseline = LinkServiceBaseline()
        self.metrics = PipelineMetrics()
        self.last_event: NormalizedEvent | None = None
        self.last_features: dict[str, Any] | None = None
        self.buffer = BoundedEventBuffer(self.config.max_buffer)
        # Optional persisted stream position/state (e.g. collector offsets or
        # queue position) carried alongside pipeline checkpoints.
        self.stream_offset: int | None = None
        self.stream_state: dict[str, Any] = {}

    def record_dropped_event(self, count: int = 1, reason: str = "overload") -> None:
        self.metrics.dropped_events += max(0, int(count))
        self.metrics.queue_depth = len(self.buffer)
        if count > 0:
            self.metrics.degraded = True
            self.metrics.last_error = reason

    def process(self, raw_event: Any) -> list[dict[str, Any]]:
        started = time.perf_counter()
        if isinstance(raw_event, NormalizedEvent):
            event = raw_event
            if event.source_id is None:
                event = replace(event, source_id=self.config.source_id)
        else:
            event = normalize_event(raw_event, source_id=self.config.source_id)
        if event.source_id is None:
            event = replace(event, source_id=self.config.source_id)

        self.metrics.processed += 1
        features = self.features.add(event)
        if features.get("late_dropped"):
            self.metrics.late_dropped += 1
            self.metrics.degraded = True
            self.metrics.last_error = "late event dropped beyond allowed lateness"
            self.metrics.last_processing_ms = (time.perf_counter() - started) * 1000
            self.metrics.total_processing_ms += self.metrics.last_processing_ms
            return []
        if features.get("late_accepted"):
            self.metrics.late_accepted += 1
        if self.baseline is not None:
            features.update(self.baseline.observe(event))

        self.last_event = event
        self.last_features = features
        active_profile = str(self.config.detection_profile or self.config.sensitivity_profile or "standard")
        features["detection_profile"] = active_profile
        features["sensitivity_profile"] = active_profile
        s1_start = time.perf_counter()
        detections = evaluate_detectors(event, features)
        self.metrics._stage1_ms.append((time.perf_counter() - s1_start) * 1000.0)
        if len(self.metrics._stage1_ms) > 512:
            del self.metrics._stage1_ms[:-512]
        self.metrics.stage1_evaluated += 1
        if detections:
            self.metrics.stage1_hits += 1
            self.metrics.ml_bypassed += 1
        else:
            self.metrics.stage2_escalated += 1
        emitted: list[dict[str, Any]] = []
        for detection in detections:
            alert = self._build_alert(event, features, detection)
            suppressed, dedup_status, dedup_meta = self.deduplicator.check(
                alert.deduplication_key, event.epoch, severity=alert.severity
            )
            if suppressed:
                self.metrics.alerts_suppressed += 1
                continue
            alert.deduplication_status = dedup_status
            payload = alert.to_dict()
            payload["repeat_count"] = int(dedup_meta.get("repeat_count", 1))
            validate_alert(payload)
            emitted.append(payload)
            self.metrics.alerts_emitted += 1

        self.metrics.accepted += 1
        self.metrics.last_event_epoch = (
            event.epoch if self.metrics.last_event_epoch is None
            else max(self.metrics.last_event_epoch, event.epoch)
        )
        self.metrics.last_processing_ms = (time.perf_counter() - started) * 1000
        self.metrics.total_processing_ms += self.metrics.last_processing_ms
        return emitted

    def process_safe(self, raw_event: Any) -> list[dict[str, Any]]:
        try:
            return self.process(raw_event)
        except (EventValidationError, ValueError, TypeError, KeyError) as exc:
            self.metrics.record_error(str(exc))
            return []

    def enqueue(self, raw_event: Any) -> bool:
        """Offer an event to the bounded ingest buffer; drops are counted/degraded."""
        accepted = self.buffer.put(raw_event)
        self.metrics.queue_depth = len(self.buffer)
        if not accepted:
            self.record_dropped_event(1, reason="ingest buffer full")
        return accepted

    def drain_buffer(self) -> Iterator[dict[str, Any]]:
        """Process buffered events in FIFO order; caller pulls at its own pace."""
        while True:
            item = self.buffer.get()
            if item is None:
                break
            self.metrics.queue_depth = len(self.buffer)
            yield from self.process_safe(item)
        self.metrics.queue_depth = 0

    def _build_alert(
        self,
        event: NormalizedEvent,
        features: dict[str, Any],
        detection: Detection,
    ) -> Alert:
        first_seen_epoch = features.get("pair_first_seen_epoch")
        if not isinstance(first_seen_epoch, (int, float)):
            first_seen_epoch = event.epoch
        first_seen = format_epoch(float(first_seen_epoch)) or event.timestamp
        if detection.detector_id == "ddos.rolling_window":
            scope_src, scope_dst = None, None
        elif detection.detector_id in ("recon.scan_fanout", "dns.entropy_ngram"):
            scope_src, scope_dst = event.src_ip, None
        else:
            scope_src, scope_dst = event.src_ip, event.dst_ip
        dedup_key = make_deduplication_key(
            detection.detector_id, detection.threat_class, scope_src, scope_dst
        )
        return Alert(
            timestamp=event.timestamp,
            flow_id=event.flow_id,
            threat_class=detection.threat_class,
            confidence=round(min(max(float(detection.confidence), 0.0), 1.0), 3),
            severity=detection.severity,
            evidence_features=detection.evidence,
            model_version=detection.model_version,
            explanation=detection.explanation,
            schema_version=SCHEMA_VERSION,
            detector_id=detection.detector_id,
            source_id=event.source_id or self.config.source_id,
            first_seen=first_seen,
            last_seen=event.timestamp,
            deduplication_key=dedup_key,
            deduplication_status="new",
            confidence_semantics=CONFIDENCE_SEMANTICS,
            missing_fields=list(features.get("missing_fields") or event.missing_fields),
            src_ip=event.src_ip,
            dst_ip=event.dst_ip,
        )

    def process_many(self, events: Iterable[Any]) -> Iterator[dict[str, Any]]:
        for event in events:
            yield from self.process_safe(event)

    def metrics_snapshot(self) -> dict[str, Any]:
        self.metrics.queue_depth = len(self.buffer)
        if self.buffer.dropped:
            self.metrics.dropped_events = max(self.metrics.dropped_events, self.buffer.dropped)
            self.metrics.degraded = True
        return self.metrics.snapshot(
            features_stats=self.features.stats(),
            dedup_stats=self.deduplicator.stats(),
        )


def run_jsonl(lines: Iterable[str], pipeline: StreamPipeline | None = None) -> Iterator[dict[str, Any]]:
    """Pull-based streaming replay; each line yields alerts immediately."""
    pipeline = pipeline or StreamPipeline()
    for line in lines:
        if not str(line).strip():
            continue
        try:
            raw = json.loads(line)
        except json.JSONDecodeError as exc:
            pipeline.metrics.record_error(f"malformed JSON: {exc}", parse=True)
            continue
        yield from pipeline.process_safe(raw)


def run_adapter(adapter: Any, pipeline: StreamPipeline | None = None) -> Iterator[dict[str, Any]]:
    """Consume a passive adapter as an iterator (natural upstream backpressure)."""
    if pipeline is None:
        pipeline = StreamPipeline(config=PipelineConfig(source_id=getattr(adapter, "source_id", "adapter")))
    before = int(getattr(adapter, "parse_errors", 0) or 0)
    for raw in adapter.iter_events():
        yield from pipeline.process_safe(raw)
    after = int(getattr(adapter, "parse_errors", 0) or 0)
    delta = max(0, after - before)
    for _ in range(delta):
        pipeline.metrics.record_error("adapter skipped malformed input record", parse=True)
