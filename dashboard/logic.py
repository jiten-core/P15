from __future__ import annotations

from collections import Counter, OrderedDict, deque
from datetime import datetime, timezone
import hashlib
import json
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
    valid_magics = (
        b"\xd4\xc3\xb2\xa1",  # pcap little-endian (usec)
        b"\xa1\xb2\xc3\xd4",  # pcap big-endian (usec)
        b"\x4d\x3c\xb2\xa1",  # pcap little-endian (nsec)
        b"\xa1\xb2\x3c\x4d",  # pcap big-endian (nsec)
        b"\x0a\x0d\x0d\x0a",  # pcapng section header block
    )
    if len(raw) < 4 or raw[:4] not in valid_magics:
        raise ValueError(
            "invalid capture file header; expected a valid PCAP or PCAPNG capture"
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
        "filename": Path(str(filename or "capture").replace("\\", "/")).name[:160] or f"capture{suffix}",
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
            "tls_ja4": getattr(event, "tls_ja4", None) or raw.get("tls_ja4"),
            "tls_ja3s": getattr(event, "tls_ja3s", None) or raw.get("tls_ja3s"),
            "tls_version": getattr(event, "tls_version", None) or raw.get("tls_version"),
            "tls_sni": getattr(event, "tls_sni", None) or raw.get("tls_sni"),
            "quic_version": getattr(event, "quic_version", None) or raw.get("quic_version"),
            "quic_packet_type": getattr(event, "quic_packet_type", None) or raw.get("quic_packet_type"),
            "quic_dcid_len": getattr(event, "quic_dcid_len", None) if getattr(event, "quic_dcid_len", None) is not None else raw.get("quic_dcid_len"),
            "query_name": getattr(event, "query_name", None) or raw.get("query_name"),
            "record_type": getattr(event, "record_type", None) or raw.get("record_type"),
            "tcp_flags": getattr(event, "tcp_flags", None) or raw.get("tcp_flags"),
            "syn": getattr(event, "syn", None) if getattr(event, "syn", None) is not None else raw.get("syn"),
            "direction": getattr(event, "direction", None) or raw.get("direction"),
            "duration_ms": getattr(event, "duration_ms", None) if getattr(event, "duration_ms", None) is not None else raw.get("duration_ms"),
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


def build_dissection_tree(
    row: dict[str, Any],
    alerts: Iterable[dict[str, Any]] = (),
) -> dict[str, Any]:
    """Build a Wireshark-style metadata dissection tree with zero payload bytes."""
    flow_id = row.get("flow_id")
    matched = [a for a in alerts if flow_id is not None and a.get("flow_id") == flow_id]
    event_type = str(row.get("event_type") or "flow").lower()

    frame_layer = {
        "flow_id": flow_id,
        "timestamp": row.get("timestamp"),
        "event_type": event_type,
        "packets": row.get("packets"),
        "bytes_out": row.get("bytes_out"),
        "bytes_in": row.get("bytes_in"),
        "duration_ms": row.get("duration_ms"),
    }
    ip_layer = {
        "src_ip": row.get("src_ip"),
        "dst_ip": row.get("dst_ip"),
        "direction": row.get("direction"),
    }
    transport_layer = {
        "protocol": row.get("protocol"),
        "src_port": row.get("src_port"),
        "dst_port": row.get("dst_port"),
        "tcp_flags": row.get("tcp_flags"),
        "syn": row.get("syn"),
    }

    app_label: str | None = None
    app_layer: dict[str, Any] = {}
    if event_type == "dns" or row.get("query_name"):
        app_label = "DNS Metadata (Question only — no payload)"
        app_layer = {
            "query_name": row.get("query_name"),
            "record_type": row.get("record_type"),
            "dns_query_length": row.get("dns_query_length"),
            "dns_query_entropy": row.get("dns_query_entropy"),
        }
    elif event_type == "quic" or row.get("quic_version") or row.get("quic_packet_type"):
        app_label = "QUIC Metadata (Header only — Initial never decrypted)"
        app_layer = {
            "quic_version": row.get("quic_version"),
            "quic_packet_type": row.get("quic_packet_type"),
            "quic_dcid_len": row.get("quic_dcid_len"),
            "tls_version": row.get("tls_version"),
            "tls_fingerprint": row.get("tls_fingerprint"),
        }
    elif any(row.get(k) for k in ("tls_fingerprint", "tls_ja4", "tls_ja3s", "tls_sni")):
        app_label = "TLS Metadata (Handshake only — JA3 / JA4 / JA3S / SNI)"
        app_layer = {
            "tls_version": row.get("tls_version"),
            "tls_sni": row.get("tls_sni"),
            "tls_fingerprint_ja3": row.get("tls_fingerprint"),
            "tls_ja4": row.get("tls_ja4"),
            "tls_ja3s": row.get("tls_ja3s"),
        }

    return {
        "frame": frame_layer,
        "network": ip_layer,
        "transport": transport_layer,
        "app_label": app_label,
        "application": app_layer,
        "privacy": {
            "metadata_only": True,
            "payload_decrypted": False,
            "payload_bytes_stored": 0,
        },
        "linked_alerts": matched,
    }


def follow_flow_series(
    history: Iterable[dict[str, Any]],
    src_ip: Any,
    dst_ip: Any,
) -> dict[str, Any]:
    """Build directional packet-size & inter-arrival timing metadata (SPLT-style).

    Strictly metadata only — inspects timestamps and byte counts across both
    directions of ``(src_ip, dst_ip)`` without any payload content.
    """
    endpoints = {str(src_ip or ""), str(dst_ip or "")}
    if not src_ip or not dst_ip:
        return {
            "points": [],
            "count": 0,
            "total_bytes_out": 0.0,
            "total_bytes_in": 0.0,
            "out_in_ratio": None,
            "mean_gap_ms": None,
            "gap_cv": None,
        }

    matched: list[dict[str, Any]] = []
    for row in history:
        r_src = str(row.get("src_ip") or "")
        r_dst = str(row.get("dst_ip") or "")
        if {r_src, r_dst} == endpoints:
            matched.append(row)

    matched.sort(key=lambda r: (r.get("epoch") is None, r.get("epoch") or 0.0, str(r.get("timestamp") or "")))

    points: list[dict[str, Any]] = []
    gaps_ms: list[float] = []
    total_out = 0.0
    total_in = 0.0
    prev_epoch: float | None = None
    origin = str(src_ip)

    for idx, row in enumerate(matched, start=1):
        is_forward = str(row.get("src_ip") or "") == origin
        b_out = float(row.get("bytes_out") or 0.0)
        b_in = float(row.get("bytes_in") or 0.0)
        if is_forward:
            signed_size = b_out
            total_out += b_out
            total_in += b_in
        else:
            signed_size = -b_out if b_out > 0 else -b_in
            total_in += b_out
            total_out += b_in

        epoch = row.get("epoch")
        gap_ms: float | None = None
        if isinstance(epoch, (int, float)) and prev_epoch is not None:
            gap_ms = max(0.0, round((float(epoch) - prev_epoch) * 1000.0, 3))
            gaps_ms.append(gap_ms)
        if isinstance(epoch, (int, float)):
            prev_epoch = float(epoch)

        points.append({
            "index": idx,
            "timestamp": row.get("timestamp"),
            "flow_id": row.get("flow_id"),
            "direction": "→" if is_forward else "←",
            "signed_bytes": signed_size,
            "bytes_abs": abs(signed_size),
            "gap_ms": gap_ms,
        })

    mean_gap: float | None = None
    gap_cv: float | None = None
    if gaps_ms:
        mean_gap = sum(gaps_ms) / len(gaps_ms)
        if mean_gap > 0 and len(gaps_ms) >= 2:
            variance = sum((g - mean_gap) ** 2 for g in gaps_ms) / len(gaps_ms)
            gap_cv = round((variance ** 0.5) / mean_gap, 4)
        mean_gap = round(mean_gap, 3)

    ratio = round(total_out / total_in, 3) if total_in > 0 else None
    return {
        "points": points,
        "count": len(points),
        "total_bytes_out": round(total_out, 1),
        "total_bytes_in": round(total_in, 1),
        "out_in_ratio": ratio,
        "mean_gap_ms": mean_gap,
        "gap_cv": gap_cv,
    }


def threat_analysis_cards(
    history: Iterable[dict[str, Any]],
    alerts: Iterable[dict[str, Any]],
) -> list[dict[str, Any]]:
    """Compute live metrics for the 6 monochrome Threat Analysis mini-cards."""
    hist = list(history)
    als = list(alerts)
    by_class: dict[str, list[dict[str, Any]]] = {}
    for a in als:
        by_class.setdefault(str(a.get("threat_class") or ""), []).append(a)

    # DDoS stats
    syn_count = sum(1 for r in hist if r.get("syn") is True)
    tcp_count = sum(1 for r in hist if str(r.get("protocol") or "").upper() == "TCP")
    syn_pct = f"{(100.0 * syn_count / tcp_count):.0f}%" if tcp_count else "0%"
    max_src_ent = max((float(r["source_entropy"]) for r in hist if r.get("source_entropy") is not None), default=0.0)
    uniq_srcs = len({r.get("src_ip") for r in hist if r.get("src_ip")})

    # C2 stats
    cvs = [float(r["pair_interarrival_cv"]) for r in hist if r.get("pair_interarrival_cv")]
    means = [float(r["pair_interarrival_mean_s"]) for r in hist if r.get("pair_interarrival_mean_s")]
    c2_pairs = len({(r.get("src_ip"), r.get("dst_ip")) for r in by_class.get("c2_beaconing", [])})

    # DNS stats
    dns_rows = [r for r in hist if str(r.get("event_type") or "").lower() == "dns" or r.get("query_name")]
    dns_ents = [float(r["dns_query_entropy"]) for r in dns_rows if r.get("dns_query_entropy") is not None]
    dns_lens = [float(r["dns_query_length"]) for r in dns_rows if r.get("dns_query_length") is not None]

    # TLS / QUIC stats
    ja3_set = {r.get("tls_fingerprint") for r in hist if r.get("tls_fingerprint") and str(r.get("event_type") or "") != "quic"}
    ja4_set = {r.get("tls_ja4") for r in hist if r.get("tls_ja4")}
    ja3s_set = {r.get("tls_ja3s") for r in hist if r.get("tls_ja3s")}
    quic_count = sum(1 for r in hist if str(r.get("event_type") or "").lower() == "quic" or r.get("quic_packet_type"))

    # Recon stats
    max_port_fanout = max((int(r["source_port_fanout"]) for r in hist if r.get("source_port_fanout") is not None), default=0)
    max_host_fanout = max((int(r["source_host_fanout"]) for r in hist if r.get("source_host_fanout") is not None), default=0)

    # Exfil stats
    total_out = sum(float(r["bytes_out"]) for r in hist if isinstance(r.get("bytes_out"), (int, float)))
    total_in = sum(float(r["bytes_in"]) for r in hist if isinstance(r.get("bytes_in"), (int, float)))
    exfil_ratios = []
    for r in hist:
        bo = r.get("bytes_out")
        bi = r.get("bytes_in")
        if isinstance(bo, (int, float)) and isinstance(bi, (int, float)) and bi > 0:
            exfil_ratios.append(bo / bi)
    max_ratio = f"{max(exfil_ratios):.1f} : 1" if exfil_ratios else "n/a"

    def _sample(vals: list[float], cap: int = 24) -> list[float]:
        if not vals:
            return []
        if len(vals) <= cap:
            return [round(float(v), 4) for v in vals]
        step = len(vals) / cap
        return [round(float(vals[int(i * step)]), 4) for i in range(cap)]

    # Real sparkline series (strictly derived from loaded capture/alerts, max 24 pts)
    ddos_spark = _sample([float(p["events_per_second"]) for p in rate_series(hist, bucket_seconds=5.0)])
    c2_spark = _sample([float(r.get("pair_interarrival_mean_s") or 0.0) for r in hist[-48:] if r.get("pair_interarrival_mean_s")])
    dns_spark = _sample([float(r.get("dns_query_entropy") or 0.0) for r in dns_rows])
    tls_rows = [
        r for r in hist
        if r.get("tls_fingerprint") or r.get("tls_ja4") or r.get("tls_ja3s") or str(r.get("event_type") or "").lower() == "quic"
    ]
    tls_spark = _sample([float(r.get("bytes_out") or 0.0) for r in tls_rows])
    scan_spark = _sample([float(r.get("source_port_fanout") or 0.0) for r in hist])
    exfil_spark = _sample([float(r.get("bytes_out") or 0.0) for r in hist])

    def _top_sev(cls_name: str) -> str:
        items = by_class.get(cls_name, [])
        for sev in ("critical", "high", "medium", "low"):
            if any(str(x.get("severity") or "").lower() == sev for x in items):
                return sev
        return "none"

    return [
        {
            "key": "ddos",
            "title": "DDoS Analysis",
            "alerts": len(by_class.get("ddos", [])),
            "severity": _top_sev("ddos"),
            "mitre": "T1498",
            "spark_kind": "area",
            "spark_points": ddos_spark,
            "metrics": [
                ("SYN ratio", syn_pct),
                ("Max src entropy", f"{max_src_ent:.2f}"),
                ("Active sources", f"{uniq_srcs:,}"),
            ],
        },
        {
            "key": "c2_beaconing",
            "title": "C2 Beaconing",
            "alerts": len(by_class.get("c2_beaconing", [])),
            "severity": _top_sev("c2_beaconing"),
            "mitre": "T1071",
            "spark_kind": "bars",
            "spark_points": c2_spark,
            "metrics": [
                ("Avg interval", f"{(sum(means) / len(means)):.1f} s" if means else "n/a"),
                ("Min CV", f"{min(cvs):.3f}" if cvs else "n/a"),
                ("Beacon pairs", f"{c2_pairs:,}"),
            ],
        },
        {
            "key": "dga_dns_tunnelling",
            "title": "DGA / DNS Tunnelling",
            "alerts": len(by_class.get("dga_dns_tunnelling", [])),
            "severity": _top_sev("dga_dns_tunnelling"),
            "mitre": "T1568.002",
            "spark_kind": "bars",
            "spark_points": dns_spark,
            "metrics": [
                ("Max entropy", f"{max(dns_ents):.2f}" if dns_ents else "n/a"),
                ("Avg query len", f"{(sum(dns_lens) / len(dns_lens)):.1f}" if dns_lens else "n/a"),
                ("DNS events", f"{len(dns_rows):,}"),
            ],
        },
        {
            "key": "encrypted_session_anomaly",
            "title": "Encrypted (TLS / QUIC)",
            "alerts": len(by_class.get("encrypted_session_anomaly", [])),
            "severity": _top_sev("encrypted_session_anomaly"),
            "mitre": "T1573",
            "spark_kind": "dots",
            "spark_points": tls_spark,
            "metrics": [
                ("JA3 / JA4", f"{len(ja3_set)} / {len(ja4_set)}"),
                ("JA3S servers", f"{len(ja3s_set):,}"),
                ("QUIC flows", f"{quic_count:,}"),
            ],
        },
        {
            "key": "reconnaissance",
            "title": "Port Scanning",
            "alerts": len(by_class.get("reconnaissance", [])),
            "severity": _top_sev("reconnaissance"),
            "mitre": "T1046",
            "spark_kind": "bars",
            "spark_points": scan_spark,
            "metrics": [
                ("Max port fan-out", f"{max_port_fanout:,}"),
                ("Max host fan-out", f"{max_host_fanout:,}"),
                ("Alerts", f"{len(by_class.get('reconnaissance', [])):,}"),
            ],
        },
        {
            "key": "data_exfiltration",
            "title": "Data Exfiltration",
            "alerts": len(by_class.get("data_exfiltration", [])),
            "severity": _top_sev("data_exfiltration"),
            "mitre": "T1048",
            "spark_kind": "area",
            "spark_points": exfil_spark,
            "metrics": [
                ("Max Out/In", max_ratio),
                ("Bytes out", f"{total_out:,.0f}"),
                ("Bytes in", f"{total_in:,.0f}"),
            ],
        },
    ]


def top_talkers(
    history: Iterable[dict[str, Any]],
    alerts: Iterable[dict[str, Any]] = (),
    *,
    limit: int = 5,
) -> list[dict[str, Any]]:
    """Rank top source IPs by alert count (when present) or event share."""
    source_rows = list(alerts) if any(a.get("src_ip") for a in alerts) else list(history)
    counts = Counter(str(r.get("src_ip")) for r in source_rows if r.get("src_ip"))
    total = sum(counts.values())
    if not total:
        return []
    return [
        {
            "src_ip": ip,
            "count": count,
            "share_pct": round(100.0 * count / total, 1),
        }
        for ip, count in counts.most_common(limit)
    ]


def peak_spike_annotation(
    series: list[dict[str, Any]],
    alerts: Iterable[dict[str, Any]] = (),
) -> dict[str, Any] | None:
    """Return the peak traffic-rate point paired with the closest threat class."""
    if not series:
        return None
    peak = max(series, key=lambda p: float(p.get("events_per_second") or 0.0))
    peak_epoch = peak.get("epoch")
    matched_class = None
    best_dist = float("inf")
    from diodeguard.schema import parse_timestamp
    for a in alerts:
        ts = a.get("timestamp")
        if peak_epoch is not None and isinstance(ts, str):
            try:
                ep = parse_timestamp(ts)
            except Exception:  # noqa: BLE001
                continue
            dist = abs(ep - float(peak_epoch))
            if dist < best_dist:
                best_dist = dist
                matched_class = a.get("threat_class")
    return {
        "timestamp": peak.get("timestamp"),
        "events_per_second": peak.get("events_per_second"),
        "threat_class": matched_class,
    }


def sensor_badge(alert: dict[str, Any]) -> str:
    """Return compact real multi-sensor badge (DG / DG+Z / DG+S / DG+Z+S)."""
    sources = [str(s).lower() for s in (alert.get("sensor_sources") or []) if s]
    if not sources:
        det = str(alert.get("detector_id") or "").lower()
        src = str(alert.get("source_id") or "").lower()
        if det.startswith("suricata"):
            sources = ["suricata"]
        elif "zeek" in src or det.startswith("zeek"):
            sources = ["zeek"]
        else:
            sources = ["diodeguard"]
    parts: list[str] = []
    if any("diodeguard" in s for s in sources):
        parts.append("DG")
    if any("zeek" in s for s in sources):
        parts.append("Z")
    if any("suricata" in s for s in sources):
        parts.append("S")
    return "+".join(parts) if parts else "DG"


def read_real_sensor_status(root: str | Path) -> list[dict[str, str]]:
    """Read honest local sensor/worker state without fabricating live metrics."""
    base = Path(root)
    items: list[dict[str, str]] = []

    spool_dir = base / "var" / "spool"
    spool_files = [
        p for p in spool_dir.iterdir()
        if p.is_file() and p.suffix.lower() in (".pcap", ".pcapng", ".cap", ".log", ".zeek", ".jsonl", ".nf", ".ipfix", ".sflow")
    ] if spool_dir.is_dir() else []
    zeek_files = [p for p in spool_files if p.suffix.lower() in (".log", ".zeek")]
    suri_eve = base / "var" / "corpus" / "heavy_suricata_eve.json"
    health_path = base / "var" / "state" / "health.json"

    items.append({
        "label": "spool",
        "value": f"{len(spool_files)} file(s)" if spool_files else "idle",
        "tone": "ok" if spool_files else "",
    })
    items.append({
        "label": "zeek",
        "value": f"{len(zeek_files)} log(s)" if zeek_files else "not configured",
        "tone": "ok" if zeek_files else "",
    })
    items.append({
        "label": "suricata",
        "value": "eve ready" if suri_eve.is_file() else "not configured",
        "tone": "ok" if suri_eve.is_file() else "",
    })

    if health_path.is_file():
        try:
            raw_text = health_path.read_text(encoding="utf-8").strip()
            if not raw_text:
                items.append({"label": "worker", "value": "starting", "tone": ""})
            else:
                payload = json.loads(raw_text)
                raw_dropped = ((payload.get("metrics") or {}).get("pipeline") or {}).get("dropped_events")
                if raw_dropped is None:
                    raw_dropped = (payload.get("metrics") or {}).get("dropped_events")
                dropped = int(raw_dropped or 0)
                degraded = bool(payload.get("degraded", False))
                items.append({
                    "label": "worker",
                    "value": f"{dropped} dropped",
                    "tone": "warn" if degraded else "ok",
                })
        except (OSError, ValueError, TypeError, json.JSONDecodeError):
            items.append({"label": "worker", "value": "idle", "tone": ""})
    else:
        items.append({"label": "worker", "value": "not configured", "tone": ""})

    try:
        import shutil as _sh
        usage = _sh.disk_usage(base)
        pct_free = round(100.0 * usage.free / max(usage.total, 1), 0)
        items.append({
            "label": "disk",
            "value": f"{pct_free:.0f}% free",
            "tone": "ok" if pct_free >= 10 else "warn",
        })
    except Exception:
        items.append({"label": "disk", "value": "n/a", "tone": ""})
    return items
