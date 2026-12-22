from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
from pathlib import Path
from typing import Any, Iterable

from .adapters import AdapterError, create_adapter, detect_adapter_format
from .pipeline import PipelineConfig, StreamPipeline
from .schema import EventValidationError, THREAT_CLASSES, format_epoch, normalize_event

REPORT_VERSION = 1

FIELD_NAMES = (
    "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "packets",
    "bytes_in", "bytes_out", "duration_ms", "direction", "query_name",
    "record_type", "tls_fingerprint", "tls_version", "tls_sni", "tcp_flags",
    "connection_outcome",
)

SUPPORTED_SUFFIXES = (
    ".jsonl", ".ndjson", ".log", ".zeek", ".pcap", ".cap", ".pcapng",
    ".nf", ".netflow", ".nfv5", ".nfv9", ".nfv10", ".ipfix", ".sflow", ".sf",
)

_LABEL_ALIASES = {
    "ddos": "ddos",
    "dos": "ddos",
    "recon": "reconnaissance",
    "scan": "reconnaissance",
    "scanning": "reconnaissance",
    "reconnaissance": "reconnaissance",
    "c2": "c2_beaconing",
    "beacon": "c2_beaconing",
    "beaconing": "c2_beaconing",
    "c2_beaconing": "c2_beaconing",
    "dns": "dga_dns_tunnelling",
    "dga": "dga_dns_tunnelling",
    "tunnel": "dga_dns_tunnelling",
    "tunneling": "dga_dns_tunnelling",
    "tunnelling": "dga_dns_tunnelling",
    "dga_dns_tunnelling": "dga_dns_tunnelling",
    "tls": "encrypted_session_anomaly",
    "encrypted": "encrypted_session_anomaly",
    "encrypted_session_anomaly": "encrypted_session_anomaly",
    "exfil": "data_exfiltration",
    "exfiltration": "data_exfiltration",
    "data_exfiltration": "data_exfiltration",
}
_BENIGN_LABELS = {"benign", "normal", "negative", "false", "0", "none", "background"}
_THREAT_LABELS = {"threat", "attack", "malicious", "positive", "true", "1", "anomaly"}


def normalize_label(value: Any) -> str | None:
    """Map common label spellings to a threat class, ``benign``, ``threat`` or ``unknown``."""
    if value is None:
        return None
    if isinstance(value, bool):
        return "threat" if value else "benign"
    text = str(value).strip().lower().replace("-", "_").replace(" ", "_")
    if not text or text in ("null", "nan", "unlabeled"):
        return None
    if text in _BENIGN_LABELS:
        return "benign"
    if text in _THREAT_LABELS:
        return "threat"
    if text in _LABEL_ALIASES:
        return _LABEL_ALIASES[text]
    return "unknown"


class _BoundedCounter:
    def __init__(self, max_keys: int = 128):
        self.max_keys = max(1, int(max_keys))
        self.counts: Counter[str] = Counter()
        self.other = 0

    def add(self, value: Any) -> None:
        key = str(value)
        if key in self.counts or len(self.counts) < self.max_keys:
            self.counts[key] += 1
        else:
            self.other += 1

    def top(self, limit: int = 10) -> dict[str, int]:
        result = dict(self.counts.most_common(max(1, int(limit))))
        if self.other:
            result["__other__"] = self.other
        return result


def _ratio(numerator: int, denominator: int) -> float | None:
    return round(numerator / denominator, 6) if denominator else None


def _safe_metric(tp: int, fp: int, fn: int, tn: int) -> dict[str, Any]:
    precision = _ratio(tp, tp + fp)
    recall = _ratio(tp, tp + fn)
    f1 = (
        round(2 * precision * recall / (precision + recall), 6)
        if precision is not None and recall is not None and (precision + recall) > 0
        else None
    )
    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "false_positive_rate": _ratio(fp, fp + tn),
        "false_negative_rate": _ratio(fn, fn + tp),
        "accuracy": _ratio(tp + tn, tp + fp + fn + tn),
    }


def label_metrics(outcomes: Iterable[tuple[str, set[str]]]) -> dict[str, Any]:
    """Compute event-level label metrics.

    Each outcome is ``(normalized_label, emitted_threat_classes)`` for one valid
    event. An event is predicted positive when at least one alert was emitted
    for that event. Per-class metrics use the emitted threat class.
    """
    items = list(outcomes)
    labeled = [(label, classes) for label, classes in items if label not in (None, "unknown")]
    benign = sum(1 for label, _ in labeled if label == "benign")
    threat = sum(1 for label, _ in labeled if label in THREAT_CLASSES or label == "threat")
    unlabeled = sum(1 for label, _ in items if label is None)
    unknown = sum(1 for label, _ in items if label == "unknown")
    binary = {"tp": 0, "fp": 0, "fn": 0, "tn": 0}
    for label, classes in labeled:
        expected = label in THREAT_CLASSES or label == "threat"
        predicted = bool(classes)
        if expected and predicted:
            binary["tp"] += 1
        elif expected and not predicted:
            binary["fn"] += 1
        elif not expected and predicted:
            binary["fp"] += 1
        else:
            binary["tn"] += 1

    per_class: dict[str, Any] = {}
    for threat_class in THREAT_CLASSES:
        tp = fp = fn = tn = 0
        for label, classes in labeled:
            actual = label == threat_class
            predicted = threat_class in classes
            if actual and predicted:
                tp += 1
            elif actual and not predicted:
                fn += 1
            elif not actual and predicted:
                fp += 1
            else:
                tn += 1
        per_class[threat_class] = _safe_metric(tp, fp, fn, tn)

    def _macro(key: str) -> float | None:
        values = [item[key] for item in per_class.values() if item.get(key) is not None]
        return round(sum(values) / len(values), 6) if values else None

    return {
        "labeled_events": len(labeled),
        "benign_events": benign,
        "threat_events": threat,
        "unlabeled_events": unlabeled,
        "unknown_label_events": unknown,
        "binary": _safe_metric(**binary),
        "per_class": per_class,
        "macro": {
            "precision": _macro("precision"),
            "recall": _macro("recall"),
            "f1": _macro("f1"),
        },
    }


def _sha256(path: Path, chunk_size: int = 1024 * 1024) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            block = handle.read(chunk_size)
            if not block:
                break
            digest.update(block)
    return digest.hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def expand_inputs(paths: Iterable[str | Path]) -> list[Path]:
    expanded: list[Path] = []
    for raw in paths:
        path = Path(raw)
        if path.is_dir():
            candidates = sorted(
                item for item in path.rglob("*")
                if item.is_file() and item.suffix.lower() in SUPPORTED_SUFFIXES
            )
            expanded.extend(candidates)
        else:
            expanded.append(path)
    return expanded


class ValidationRun:
    """Read-only validation/reporting over local passive metadata files."""

    def __init__(
        self,
        *,
        max_events: int | None = None,
        pipeline: StreamPipeline | None = None,
        label_field: str = "label",
        include_hash: bool = False,
        source_id: str = "validation",
        detection_profile: str = "standard",
    ):
        self.max_events = None if max_events is None else max(0, int(max_events))
        self.pipeline = pipeline or StreamPipeline(
            config=PipelineConfig(source_id=source_id, detection_profile=detection_profile)
        )
        self.label_field = label_field
        self.include_hash = include_hash
        self.files: list[dict[str, Any]] = []
        self.records_seen = 0
        self.valid_events = 0
        self.invalid_events = 0
        self.adapter_parse_errors = 0
        self.processing_errors = 0
        self.truncated = False
        self.field_presence: Counter[str] = Counter()
        self.event_types: _BoundedCounter = _BoundedCounter(64)
        self.protocols: _BoundedCounter = _BoundedCounter(64)
        self.top_src_ips: _BoundedCounter = _BoundedCounter(128)
        self.top_dst_ips: _BoundedCounter = _BoundedCounter(128)
        self.top_dst_ports: _BoundedCounter = _BoundedCounter(128)
        self.alerts_by_class: Counter[str] = Counter()
        self.alert_count = 0
        self.labeled_outcomes: list[tuple[str, set[str]]] = []
        self.error_samples: list[str] = []
        self.first_epoch: float | None = None
        self.last_epoch: float | None = None
        self.out_of_order_events = 0
        self.max_gap_seconds: float | None = None
        self.min_gap_seconds: float | None = None
        self._previous_epoch: float | None = None

    def _record_error(self, message: str) -> None:
        if len(self.error_samples) < 20:
            self.error_samples.append(message)

    def add_file(
        self,
        path: str | Path,
        *,
        input_format: str = "auto",
        source_id: str | None = None,
        base_epoch: float | None = None,
    ) -> dict[str, Any]:
        candidate = Path(path)
        file_report: dict[str, Any] = {
            "path": str(candidate),
            "format": input_format,
            "exists": candidate.exists(),
            "size_bytes": candidate.stat().st_size if candidate.exists() else None,
            "mtime_ns": candidate.stat().st_mtime_ns if candidate.exists() else None,
            "sha256": _sha256(candidate) if self.include_hash and candidate.exists() else None,
            "records_seen": 0,
            "valid_events": 0,
            "invalid_events": 0,
            "adapter_parse_errors": 0,
            "processing_errors": 0,
            "skipped_records": 0,
            "skipped_log_types": {},
            "alerts": 0,
            "alerts_by_class": {},
            "label_metrics": label_metrics([]),
            "field_presence": {},
            "missing_field_rates": {},
            "timestamp": {},
            "event_types": {},
            "protocols": {},
            "top_src_ips": {},
            "top_dst_ips": {},
            "top_dst_ports": {},
            "degraded": False,
            "error": None,
        }
        if not candidate.exists():
            file_report["error"] = "input file does not exist"
            self.files.append(file_report)
            return file_report
        try:
            actual_format = (
                detect_adapter_format(candidate)
                if input_format == "auto" else input_format
            )
            file_report["format"] = actual_format
            adapter = create_adapter(
                candidate,
                format=input_format,
                source_id=source_id,
                base_epoch=base_epoch,
            )
        except (AdapterError, ValueError, OSError) as exc:
            file_report["error"] = str(exc)
            self.files.append(file_report)
            return file_report

        start_labeled = len(self.labeled_outcomes)
        start_adapter_errors = int(getattr(adapter, "parse_errors", 0) or 0)
        file_presence: Counter[str] = Counter()
        file_event_types = _BoundedCounter(64)
        file_protocols = _BoundedCounter(64)
        file_src_ips = _BoundedCounter(128)
        file_dst_ips = _BoundedCounter(128)
        file_dst_ports = _BoundedCounter(128)
        file_alerts_by_class: Counter[str] = Counter()
        file_first_epoch: float | None = None
        file_last_epoch: float | None = None
        file_out_of_order = 0
        file_max_gap: float | None = None
        file_min_gap: float | None = None
        file_previous_epoch: float | None = None

        try:
            for raw in adapter.iter_events():
                if self.max_events is not None and self.records_seen >= self.max_events:
                    self.truncated = True
                    break
                self.records_seen += 1
                file_report["records_seen"] += 1
                if not isinstance(raw, dict):
                    self.invalid_events += 1
                    file_report["invalid_events"] += 1
                    self._record_error(f"{candidate.name}: non-object record")
                    continue
                label = normalize_label(raw.get(self.label_field))
                try:
                    event = normalize_event(raw, source_id=adapter.source_id)
                except (EventValidationError, TypeError, ValueError) as exc:
                    self.invalid_events += 1
                    file_report["invalid_events"] += 1
                    self._record_error(f"{candidate.name}: {exc}")
                    continue
                self.valid_events += 1
                file_report["valid_events"] += 1
                for name in FIELD_NAMES:
                    if getattr(event, name, None) is not None:
                        self.field_presence[name] += 1
                        file_presence[name] += 1
                self.event_types.add(event.event_type)
                file_event_types.add(event.event_type)
                if event.protocol is not None:
                    self.protocols.add(event.protocol.upper())
                    file_protocols.add(event.protocol.upper())
                if event.src_ip is not None:
                    self.top_src_ips.add(event.src_ip)
                    file_src_ips.add(event.src_ip)
                if event.dst_ip is not None:
                    self.top_dst_ips.add(event.dst_ip)
                    file_dst_ips.add(event.dst_ip)
                if event.dst_port is not None:
                    self.top_dst_ports.add(event.dst_port)
                    file_dst_ports.add(event.dst_port)

                epoch = event.epoch
                if self.first_epoch is None or epoch < self.first_epoch:
                    self.first_epoch = epoch
                if self.last_epoch is None or epoch > self.last_epoch:
                    self.last_epoch = epoch
                if file_first_epoch is None or epoch < file_first_epoch:
                    file_first_epoch = epoch
                if file_last_epoch is None or epoch > file_last_epoch:
                    file_last_epoch = epoch
                if file_previous_epoch is not None:
                    gap = epoch - file_previous_epoch
                    if gap < 0:
                        file_out_of_order += 1
                    if file_max_gap is None or gap > file_max_gap:
                        file_max_gap = gap
                    if file_min_gap is None or gap < file_min_gap:
                        file_min_gap = gap
                file_previous_epoch = epoch
                if self._previous_epoch is not None:
                    if epoch - self._previous_epoch < 0:
                        self.out_of_order_events += 1
                    gap = epoch - self._previous_epoch
                    if self.max_gap_seconds is None or gap > self.max_gap_seconds:
                        self.max_gap_seconds = gap
                    if self.min_gap_seconds is None or gap < self.min_gap_seconds:
                        self.min_gap_seconds = gap
                self._previous_epoch = epoch

                try:
                    alerts = self.pipeline.process(event)
                except Exception as exc:  # noqa: BLE001 - report one bad event, continue
                    self.processing_errors += 1
                    file_report["processing_errors"] += 1
                    self._record_error(f"{candidate.name}: processing error: {exc}")
                    alerts = []
                alert_classes = {
                    str(alert.get("threat_class")) for alert in alerts
                    if isinstance(alert, dict) and alert.get("threat_class")
                }
                if label is not None:
                    self.labeled_outcomes.append((label, alert_classes))
                for alert in alerts:
                    threat_class = str(alert.get("threat_class") or "unknown")
                    self.alerts_by_class[threat_class] += 1
                    file_alerts_by_class[threat_class] += 1
                    self.alert_count += 1
        except (AdapterError, OSError, ValueError) as exc:
            file_report["error"] = str(exc)
            self._record_error(f"{candidate.name}: {exc}")

        end_adapter_errors = int(getattr(adapter, "parse_errors", 0) or 0)
        adapter_errors = max(0, end_adapter_errors - start_adapter_errors)
        self.adapter_parse_errors += adapter_errors
        file_report["adapter_parse_errors"] = adapter_errors
        file_report["skipped_records"] = int(getattr(adapter, "skipped_records", 0) or 0)
        file_report["skipped_log_types"] = dict(getattr(adapter, "skipped_log_types", {}) or {})
        file_report["alerts"] = sum(file_alerts_by_class.values())
        file_report["alerts_by_class"] = dict(sorted(file_alerts_by_class.items()))
        file_report["label_metrics"] = label_metrics(self.labeled_outcomes[start_labeled:])
        valid = max(0, file_report["valid_events"])
        file_report["field_presence"] = {
            name: {
                "count": int(file_presence.get(name, 0)),
                "rate": _ratio(int(file_presence.get(name, 0)), valid),
            }
            for name in FIELD_NAMES
        }
        file_report["missing_field_rates"] = {
            name: {
                "count": max(0, valid - int(file_presence.get(name, 0))),
                "rate": _ratio(max(0, valid - int(file_presence.get(name, 0))), valid),
            }
            for name in FIELD_NAMES
        }
        file_report["timestamp"] = {
            "first": format_epoch(file_first_epoch),
            "last": format_epoch(file_last_epoch),
            "out_of_order_events": file_out_of_order,
            "max_gap_seconds": round(file_max_gap, 6) if file_max_gap is not None else None,
            "min_gap_seconds": round(file_min_gap, 6) if file_min_gap is not None else None,
        }
        file_report["event_types"] = file_event_types.top(16)
        file_report["protocols"] = file_protocols.top(16)
        file_report["top_src_ips"] = file_src_ips.top(10)
        file_report["top_dst_ips"] = file_dst_ips.top(10)
        file_report["top_dst_ports"] = file_dst_ports.top(10)
        file_report["degraded"] = bool(self.pipeline.metrics.degraded)
        self.files.append(file_report)
        return file_report

    def report(self) -> dict[str, Any]:
        metrics = self.pipeline.metrics_snapshot()
        features = self.pipeline.features.stats()
        files_with_errors = [
            str(item.get("path")) for item in self.files if item.get("error")
        ]
        return {
            "report_version": REPORT_VERSION,
            "generated_at": _utc_now(),
            "disclosure": (
                "Local passive metadata validation only. Label metrics depend on the "
                "supplied labels and heuristic detector behavior; they are not a "
                "production accuracy claim unless validated on representative traffic."
            ),
            "synthetic_notice": (
                "If these inputs were produced by diodeguard.synthetic or test fixtures, "
                "all metrics are synthetic and must not be presented as production accuracy."
            ),
            "production_accuracy_claim": False,
            "inputs": self.files,
            "totals": {
                "files": len(self.files),
                "records_seen": self.records_seen,
                "valid_events": self.valid_events,
                "invalid_events": self.invalid_events,
                "adapter_parse_errors": self.adapter_parse_errors,
                "processing_errors": self.processing_errors,
                "alerts": self.alert_count,
                "alerts_by_class": dict(sorted(self.alerts_by_class.items())),
                "truncated": self.truncated,
                "files_with_errors": files_with_errors,
            },
            "field_presence": {
                name: {
                    "count": int(self.field_presence.get(name, 0)),
                    "rate": _ratio(int(self.field_presence.get(name, 0)), self.valid_events),
                }
                for name in FIELD_NAMES
            },
            "missing_field_rates": {
                name: {
                    "count": max(0, self.valid_events - int(self.field_presence.get(name, 0))),
                    "rate": _ratio(
                        max(0, self.valid_events - int(self.field_presence.get(name, 0))),
                        self.valid_events,
                    ),
                }
                for name in FIELD_NAMES
            },
            "event_types": self.event_types.top(32),
            "protocols": self.protocols.top(32),
            "top_src_ips": self.top_src_ips.top(20),
            "top_dst_ips": self.top_dst_ips.top(20),
            "top_dst_ports": self.top_dst_ports.top(20),
            "timestamp": {
                "first": format_epoch(self.first_epoch),
                "last": format_epoch(self.last_epoch),
                "out_of_order_events": self.out_of_order_events,
                "max_gap_seconds": round(self.max_gap_seconds, 6)
                if self.max_gap_seconds is not None else None,
                "min_gap_seconds": round(self.min_gap_seconds, 6)
                if self.min_gap_seconds is not None else None,
            },
            "labels": label_metrics(self.labeled_outcomes),
            "pipeline": metrics,
            "bounded_state": {
                "tracked": features,
                "limits": {
                    "max_events": self.pipeline.config.max_events,
                    "max_keys": self.pipeline.config.max_keys,
                    "max_fanout": self.pipeline.config.max_fanout,
                    "max_dns_ngrams": self.pipeline.features.config.dns_ngram_max_keys,
                },
                "within_limits": (
                    features.get("events", 0) <= self.pipeline.config.max_events
                    and features.get("pairs", 0) <= self.pipeline.config.max_keys
                    and features.get("sources", 0) <= self.pipeline.config.max_keys
                    and features.get("dest_proto", 0) <= self.pipeline.config.max_keys
                    and features.get("dns_clients", 0) <= self.pipeline.config.max_keys
                    and features.get("tls_fingerprints", 0) <= self.pipeline.config.max_keys
                    and features.get("dns_ngrams", 0) <= self.pipeline.features.config.dns_ngram_max_keys
                ),
            },
            "error_samples": list(self.error_samples),
            "strict_ok": (
                self.invalid_events == 0
                and self.adapter_parse_errors == 0
                and self.processing_errors == 0
                and not files_with_errors
            ),
        }


def validate_file(
    path: str | Path,
    *,
    input_format: str = "auto",
    max_events: int | None = None,
    source_id: str | None = None,
    base_epoch: float | None = None,
    label_field: str = "label",
    include_hash: bool = False,
    detection_profile: str = "standard",
) -> dict[str, Any]:
    run = ValidationRun(
        max_events=max_events,
        label_field=label_field,
        include_hash=include_hash,
        source_id=source_id or "validation",
        detection_profile=detection_profile,
    )
    run.add_file(
        path, input_format=input_format, source_id=source_id, base_epoch=base_epoch
    )
    return run.report()


def validate_inputs(
    paths: Iterable[str | Path],
    *,
    input_format: str = "auto",
    max_events: int | None = None,
    source_id: str | None = None,
    base_epoch: float | None = None,
    label_field: str = "label",
    include_hash: bool = False,
    detection_profile: str = "standard",
) -> dict[str, Any]:
    run = ValidationRun(
        max_events=max_events,
        label_field=label_field,
        include_hash=include_hash,
        source_id=source_id or "validation",
        detection_profile=detection_profile,
    )
    for path in expand_inputs(paths):
        run.add_file(
            path, input_format=input_format, source_id=source_id, base_epoch=base_epoch
        )
    return run.report()


__all__ = [
    "ValidationRun",
    "validate_file",
    "validate_inputs",
    "label_metrics",
    "normalize_label",
    "expand_inputs",
    "FIELD_NAMES",
    "REPORT_VERSION",
]
