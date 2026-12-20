from __future__ import annotations

from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
import hashlib
import time
from pathlib import Path
import tempfile
from typing import Any, Callable, Iterable

from diodeguard.adapters import (
    AdapterError,
    create_adapter,
    detect_adapter_format,
)
from diodeguard.pipeline import PipelineConfig, StreamPipeline

CAPTURE_UPLOAD_SUFFIXES = (".pcap", ".pcapng", ".cap")
CAPTURE_UPLOAD_MAX_BYTES = 100 * 1024 * 1024

FORMAT_LABELS = {
    "jsonl": "Normalized JSONL flows",
    "pcap": "PCAP / pcapng (Wireshark-compatible)",
    "netflow": "NetFlow v5/v9",
    "ipfix": "IPFIX (NetFlow v10)",
    "sflow": "sFlow v5",
    "zeek": "Zeek TSV / JSON logs",
}


def format_display_name(format_name: str | None) -> str:
    if not format_name:
        return "Unknown"
    return FORMAT_LABELS.get(str(format_name).lower(), str(format_name))


def stage_uploaded_capture(
    data: bytes,
    filename: str,
    *,
    staging_dir: str | Path | None = None,
    max_bytes: int = CAPTURE_UPLOAD_MAX_BYTES,
) -> dict[str, Any]:
    """Persist an uploaded local capture in an isolated temp path for passive replay.

    This is local input staging only: the uploaded source is never modified or
    sent anywhere, and the staged path is keyed by content hash.
    """
    raw = bytes(data or b"")
    if not raw:
        raise ValueError("uploaded capture is empty")
    if len(raw) > int(max_bytes):
        raise ValueError(
            f"uploaded capture is {len(raw)} bytes; limit is {int(max_bytes)} bytes"
        )
    suffix = Path(str(filename or "")).suffix.lower()
    if suffix not in CAPTURE_UPLOAD_SUFFIXES:
        raise ValueError(
            "unsupported capture suffix; upload .pcap, .pcapng, or .cap"
        )
    directory = (
        Path(staging_dir)
        if staging_dir is not None
        else Path(tempfile.gettempdir()) / "diodeguard_dashboard_captures"
    )
    directory.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256(raw).hexdigest()
    target = directory / f"capture-{digest[:24]}{suffix}"
    if not target.exists():
        temp_target = target.with_name(f"{target.name}.{time.time_ns()}.part")
        temp_target.write_bytes(raw)
        temp_target.replace(target)
    return {
        "path": str(target),
        "filename": Path(str(filename or "capture")).name[:160] or f"capture{suffix}",
        "suffix": suffix,
        "sha256": digest,
        "size_bytes": len(raw),
    }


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
    """Passive local-file replay state for the dashboard (separate from detectors)."""

    def __init__(
        self,
        fixture_path: str | Path = "data/demo_flows.jsonl",
        *,
        source_id: str = "synthetic-replay",
        input_format: str = "auto",
        suppression_seconds: float = 15.0,
        max_history: int = 2000,
        max_events: int | None = 5000,
    ):
        self.fixture_path = Path(fixture_path)
        self.source_id = source_id
        self.requested_format = (input_format or "auto").lower()
        self.adapter_format: str | None = None
        self.suppression_seconds = suppression_seconds
        self.max_history = max(1, int(max_history))
        self.max_events = int(max_events) if max_events and int(max_events) > 0 else None
        self.events: list[dict[str, Any]] = []
        self.fixture_errors = 0
        self.fixture_error: str | None = None
        self.truncated = False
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
        self.events = []
        self.fixture_errors = 0
        self.fixture_error = None
        self.truncated = False
        self.adapter_format = None
        if not self.fixture_path.exists():
            self.fixture_errors = 1
            self.fixture_error = f"input file does not exist: {self.fixture_path}"
            return
        try:
            self.adapter_format = (
                detect_adapter_format(self.fixture_path)
                if self.requested_format == "auto"
                else self.requested_format
            )
            adapter = create_adapter(
                self.fixture_path,
                format=self.requested_format,
                source_id=self.source_id,
            )
            events: list[dict[str, Any]] = []
            for event in adapter.iter_events():
                if not isinstance(event, dict):
                    continue
                events.append(event)
                if self.max_events is not None and len(events) >= self.max_events:
                    self.truncated = True
                    break
            self.events = events
            self.fixture_errors = int(getattr(adapter, "parse_errors", 0) or 0)
        except (AdapterError, OSError, ValueError) as exc:
            self.events = []
            self.fixture_errors = 1
            self.fixture_error = str(exc)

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
        event_type = getattr(event, "event_type", None) or raw.get("event_type")
        self.history.append({
            "timestamp": timestamp,
            "epoch": epoch,
            "flow_id": getattr(event, "flow_id", None) or raw.get("flow_id"),
            "event_type": event_type,
            "src_ip": getattr(event, "src_ip", None) or raw.get("src_ip"),
            "dst_ip": getattr(event, "dst_ip", None) or raw.get("dst_ip"),
            "src_port": getattr(event, "src_port", None) if getattr(event, "src_port", None) is not None else raw.get("src_port"),
            "dst_port": getattr(event, "dst_port", None) if getattr(event, "dst_port", None) is not None else raw.get("dst_port"),
            "protocol": getattr(event, "protocol", None) or raw.get("protocol"),
            "tls_fingerprint": getattr(event, "tls_fingerprint", None) or raw.get("tls_fingerprint"),
            "tls_version": getattr(event, "tls_version", None) or raw.get("tls_version"),
            "tls_sni": getattr(event, "tls_sni", None) or raw.get("tls_sni"),
            "query_name": getattr(event, "query_name", None) or raw.get("query_name"),
            "record_type": getattr(event, "record_type", None) or raw.get("record_type"),
            "tcp_flags": getattr(event, "tcp_flags", None) or raw.get("tcp_flags"),
            "syn": getattr(event, "syn", None) if getattr(event, "syn", None) is not None else raw.get("syn"),
            "bytes_out": getattr(event, "bytes_out", raw.get("bytes_out")),
            "bytes_in": getattr(event, "bytes_in", raw.get("bytes_in")),
            "packets": getattr(event, "packets", raw.get("packets")),
            "missing_fields": list(getattr(event, "missing_fields", None) or []),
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
            "adapter_format": self.adapter_format,
            "fixture_parse_errors": self.fixture_errors,
            "fixture_error": self.fixture_error,
            "truncated": self.truncated,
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


def _sum_field(rows: list[dict[str, Any]], field: str) -> float:
    total = 0.0
    for row in rows:
        value = row.get(field)
        if isinstance(value, (int, float)):
            total += float(value)
    return total


def entity_summary(history: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Capture-level entity/throughput summary over replay metadata history.

    Missing numeric fields contribute nothing to byte totals (they stay
    visible as gaps in per-record views); counts only include present values.
    """
    rows = list(history)
    sources = {row.get("src_ip") for row in rows if row.get("src_ip")}
    destinations = {row.get("dst_ip") for row in rows if row.get("dst_ip")}
    protocols = Counter(
        str(row.get("protocol")) for row in rows if row.get("protocol")
    )
    epochs = [float(row["epoch"]) for row in rows if isinstance(row.get("epoch"), (int, float))]
    span_seconds = (max(epochs) - min(epochs)) if len(epochs) >= 2 else 0.0
    bytes_out = _sum_field(rows, "bytes_out")
    bytes_in = _sum_field(rows, "bytes_in")
    total_bytes = bytes_out + bytes_in
    return {
        "events": len(rows),
        "unique_sources": len(sources),
        "unique_destinations": len(destinations),
        "protocols": dict(sorted(protocols.items())),
        "top_protocol": protocols.most_common(1)[0][0] if protocols else "none",
        "dns_events": sum(1 for row in rows if row.get("event_type") == "dns" or row.get("query_name")),
        "tls_events": sum(
            1 for row in rows
            if row.get("tls_fingerprint") and row.get("event_type") != "quic"
        ),
        "quic_events": sum(1 for row in rows if row.get("event_type") == "quic"),
        "bytes_out": bytes_out,
        "bytes_in": bytes_in,
        "packets": int(_sum_field(rows, "packets")),
        "span_seconds": round(span_seconds, 3),
        "represented_mbps": round(total_bytes * 8 / span_seconds / 1_000_000, 6) if span_seconds > 0 else 0.0,
    }


def top_destinations(history: Iterable[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    """Largest destinations by outbound bytes, then event count."""
    grouped: dict[str, dict[str, Any]] = {}
    for row in history:
        dst_ip = row.get("dst_ip") or "unknown"
        entry = grouped.setdefault(dst_ip, {
            "Destination": dst_ip,
            "Events": 0,
            "Bytes out": 0.0,
            "Bytes in": 0.0,
            "Packets": 0.0,
            "First seen": row.get("timestamp"),
            "Last seen": row.get("timestamp"),
        })
        entry["Events"] += 1
        for source_field, label in (
            ("bytes_out", "Bytes out"),
            ("bytes_in", "Bytes in"),
            ("packets", "Packets"),
        ):
            value = row.get(source_field)
            if isinstance(value, (int, float)):
                entry[label] += float(value)
        entry["Last seen"] = row.get("timestamp") or entry["Last seen"]
    ranked = sorted(
        grouped.values(),
        key=lambda item: (-item["Bytes out"], -item["Events"], item["Destination"]),
    )
    for entry in ranked:
        for label in ("Bytes out", "Bytes in", "Packets"):
            entry[label] = int(entry[label])
    return ranked[: max(0, int(limit))]


_FILTER_FIELDS = {
    "ip.src": "Source",
    "ip.dst": "Destination",
    "ip.addr": None,  # either endpoint
    "tcp.srcport": "Sport",
    "tcp.dstport": "Dport",
    "udp.srcport": "Sport",
    "udp.dstport": "Dport",
    "sport": "Sport",
    "dport": "Dport",
    "frame.protocols": "Proto",
    "protocol": "Proto",
    "event_type": "Type",
    "type": "Type",
}


def _filter_term_matches(record: dict[str, Any], term: str) -> bool:
    lowered = term.lower()
    if lowered in ("dns", "tls", "quic", "tcp", "udp", "http"):
        if lowered == "dns":
            return str(record.get("Type", "")).lower() == "dns"
        if lowered == "quic":
            return str(record.get("Type", "")).lower() == "quic"
        if lowered == "tls":
            info = str(record.get("Info (metadata only)", ""))
            return "TLS" in info or "ja3-" in info.lower()
        if lowered == "http":
            ports = {record.get("Sport"), record.get("Dport")}
            return 80 in ports or "HTTP" in str(record.get("Info (metadata only)", ""))
        return str(record.get("Proto", "")).upper() == lowered.upper()
    return lowered in " ".join(str(v) for v in record.values() if v is not None).lower()


def matches_display_filter(record: dict[str, Any], query: str) -> bool:
    """Wireshark-style display filter over one explorer record.

    Supports bare substring terms (legacy behaviour), protocol words
    (``dns``/``tls``/``quic``/``tcp``/``udp``/``http``), and field comparisons
    such as ``ip.src == 198.51.100.10``, ``tcp.dstport == 443`` or
    ``udp.port != 53``. Whitespace-separated terms are ANDed. ``dns.qry.name``
    and ``tls.sni`` match against the record's Info text, which carries the
    query name / SNI / fingerprint for metadata rows.
    """
    text = (query or "").strip()
    if not text:
        return True
    tokens = text.split()
    index = 0
    while index < len(tokens):
        token = tokens[index]
        operator = None
        field = None
        value = None
        if "==" in token or "!=" in token:
            for candidate in ("==", "!="):
                if candidate in token:
                    field, value = token.split(candidate, 1)
                    operator = candidate
                    break
        elif index + 2 < len(tokens) and tokens[index + 1] in ("==", "!=", "contains"):
            field, operator, value = token, tokens[index + 1], tokens[index + 2]
            index += 2
        if operator is None:
            if not _filter_term_matches(record, token):
                return False
            index += 1
            continue
        field_name = (field or "").lower()
        needle = (value or "").strip().lower()
        if field_name in ("dns.qry.name", "dns.query_name", "tls.sni", "sni"):
            haystack = str(record.get("Info (metadata only)", "")).lower()
            matched = needle in haystack
        elif field_name == "ip.addr":
            matched = needle in {str(record.get("Source", "")).lower(), str(record.get("Destination", "")).lower()}
        elif field_name in ("tcp.port", "udp.port", "port"):
            matched = needle in {str(record.get("Sport", "")), str(record.get("Dport", ""))}
        elif field_name in _FILTER_FIELDS and _FILTER_FIELDS[field_name]:
            actual = str(record.get(_FILTER_FIELDS[field_name], "")).lower()
            if operator == "contains":
                matched = needle in actual
            else:
                try:
                    matched = int(actual) == int(needle)
                except ValueError:
                    matched = actual == needle
        else:
            # Unknown field: fall back to substring on the whole record.
            matched = needle in " ".join(str(v) for v in record.values() if v is not None).lower()
        if operator == "!=":
            matched = not matched
        if not matched:
            return False
        index += 1
    return True


def passive_file_signature(path: str | Path, label: str = "") -> tuple[Any, ...]:
    """Change-detection signature for a diode-fed passive snapshot file.

    Includes size and mtime so appending/replacing the spool file (the
    one-way enclave drop pattern) is detected on the next dashboard rerun
    without opening any socket. Missing files sign as ``(path, label, None, None)``.
    """
    candidate = Path(path)
    try:
        resolved = str(candidate.resolve())
    except OSError:
        resolved = str(candidate)
    try:
        stat = candidate.stat()
        return (resolved, label, stat.st_size, stat.st_mtime_ns)
    except OSError:
        return (resolved, label, None, None)
