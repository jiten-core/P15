from __future__ import annotations

from bisect import bisect_left, bisect_right
from collections import Counter, OrderedDict, deque
from dataclasses import asdict, dataclass, fields
from math import log2
from typing import Any

from .flow_agg import is_pure_ack
from .schema import parse_timestamp
from .sketches import (
    DEFAULT_SKETCH_BITS,
    DEFAULT_SKETCH_THRESHOLD,
    LinearCountingSketch,
)


def _epoch(event: Any) -> float:
    value = event.get("epoch") if hasattr(event, "get") else None
    if value is not None:
        try:
            return float(value)
        except (TypeError, ValueError):
            pass
    timestamp = event.get("timestamp") if hasattr(event, "get") else None
    if timestamp:
        try:
            return parse_timestamp(timestamp)
        except Exception:
            pass
    return 0.0


def char_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = Counter(value)
    n = len(value)
    return -sum((v / n) * log2(v / n) for v in counts.values())


def shannon_entropy(values: list[Any]) -> float:
    if not values:
        return 0.0
    counts = Counter(values)
    total = len(values)
    return -sum((n / total) * log2(n / total) for n in counts.values())


def _entropy_from_counts(counts: dict[Any, int], total: int) -> float:
    if total <= 0 or not counts:
        return 0.0
    return -sum((count / total) * log2(count / total) for count in counts.values())


def _unique_from_counts(
    counts: dict[Any, int],
    total_values: int,
    *,
    threshold: int,
    bits: int,
) -> tuple[int | float, bool]:
    if total_values <= max(0, int(threshold)):
        return len(counts), False
    sketch = LinearCountingSketch(bits=bits)
    for key in counts:
        sketch.add(key)
    return sketch.estimate(), True


def _cv(values: list[float]) -> float | None:
    if len(values) < 2:
        return None
    mean = sum(values) / len(values)
    if mean == 0:
        return 0.0
    variance = sum((x - mean) ** 2 for x in values) / len(values)
    return (variance ** 0.5) / abs(mean)


def _mean_std(values: list[float]) -> tuple[float | None, float | None]:
    if not values:
        return None, None
    mean = sum(values) / len(values)
    variance = sum((x - mean) ** 2 for x in values) / len(values)
    return mean, variance ** 0.5


def _periodicity_autocorr(gaps: list[float], max_lag: int = 6) -> float | None:
    """Pure-Python max normalized autocorrelation across lags 1..max_lag.
    Detects alternating/multi-interval and jittered C2 beacons without numpy/scipy."""
    n = len(gaps)
    if n < 4:
        return None
    mean = sum(gaps) / n
    centered = [g - mean for g in gaps]
    denom = sum(c * c for c in centered)
    if denom <= 1e-12:
        # Constant inter-arrival gaps -> perfectly periodic.
        return 1.0
    best = 0.0
    for lag in range(1, min(max_lag, n // 2) + 1):
        num = sum(centered[i] * centered[i + lag] for i in range(n - lag))
        val = num / denom
        if val > best:
            best = val
    return round(min(1.0, max(0.0, best)), 4)


def _gap_mad_ratio(gaps: list[float]) -> float | None:
    """Robust median-absolute-deviation / median ratio of inter-arrival gaps."""
    if len(gaps) < 3:
        return None
    s = sorted(gaps)
    mid = len(s) // 2
    med = s[mid] if len(s) % 2 else 0.5 * (s[mid - 1] + s[mid])
    if med <= 1e-9:
        return 0.0
    abs_dev = sorted(abs(g - med) for g in s)
    mad = abs_dev[mid] if len(abs_dev) % 2 else 0.5 * (abs_dev[mid - 1] + abs_dev[mid])
    return round(mad / med, 4)


@dataclass
class FeatureConfig:
    max_events: int = 5000
    max_keys: int = 4096
    max_fanout: int = 512
    max_pair_history: int = 64
    max_source_history: int = 512
    max_dest_history: int = 512
    max_dns_history: int = 256
    ttl_seconds: float = 1800.0
    max_lateness_seconds: float = 300.0
    ddos_windows: tuple[float, ...] = (1.0, 10.0, 60.0)
    scan_windows: tuple[float, ...] = (10.0, 60.0, 300.0)
    dns_windows: tuple[float, ...] = (60.0, 300.0)
    tls_windows: tuple[float, ...] = (60.0, 300.0)
    exfil_windows: tuple[float, ...] = (60.0, 300.0, 1800.0)
    beacon_windows: tuple[float, ...] = (300.0, 900.0, 1800.0)
    dns_ngram_max_keys: int = 8192
    destination_ttl_seconds: float | None = None
    sketch_threshold: int = DEFAULT_SKETCH_THRESHOLD
    sketch_bits: int = DEFAULT_SKETCH_BITS


FEATURE_STATE_VERSION = 1
_TUPLE_CONFIG_FIELDS = {
    "ddos_windows",
    "scan_windows",
    "dns_windows",
    "tls_windows",
    "exfil_windows",
    "beacon_windows",
}


def feature_config_to_dict(config: FeatureConfig) -> dict[str, Any]:
    return asdict(config)


def feature_config_from_dict(payload: dict[str, Any] | None) -> FeatureConfig:
    values = dict(payload or {})
    known = {field.name for field in fields(FeatureConfig)}
    cleaned: dict[str, Any] = {}
    for name in known:
        if name not in values:
            continue
        value = values[name]
        if name in _TUPLE_CONFIG_FIELDS:
            cleaned[name] = tuple(float(item) for item in value)
        elif name == "destination_ttl_seconds":
            cleaned[name] = None if value is None else float(value)
        elif name in ("max_events", "max_keys", "max_fanout", "max_pair_history",
                      "max_source_history", "max_dest_history", "max_dns_history",
                      "dns_ngram_max_keys", "sketch_threshold", "sketch_bits"):
            cleaned[name] = int(value)
        else:
            cleaned[name] = float(value)
    return FeatureConfig(**cleaned)


SERVICE_PORTS = {
    21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http",
    110: "pop3", 123: "ntp", 143: "imap", 161: "snmp", 389: "ldap", 443: "https",
    445: "smb", 465: "smtps", 587: "submission", 993: "imaps", 995: "pop3s",
    1433: "mssql", 1521: "oracle", 3306: "mysql", 3389: "rdp", 5432: "postgres",
    6379: "redis", 8080: "http-alt", 8443: "https-alt", 9200: "elasticsearch",
}

OUTCOME_FAILURES = {"failed", "failure", "blocked", "rejected", "timeout", "denied"}


class RollingFeatures:
    """Bounded event-time metadata state. Never stores packet payloads."""

    def __init__(
        self,
        max_events: int = 5000,
        max_keys: int = 4096,
        max_fanout: int = 512,
        config: FeatureConfig | None = None,
    ):
        cfg = config or FeatureConfig()
        self.config = cfg
        self.max_events = max_events if config is None else cfg.max_events
        self.max_keys = max_keys if config is None else cfg.max_keys
        self.max_fanout = max_fanout if config is None else cfg.max_fanout
        self.ttl_seconds = cfg.ttl_seconds
        self.max_lateness_seconds = cfg.max_lateness_seconds

        # Compact global-window records (epoch, src_ip, dst_ip, protocol) keep
        # snapshots cheap while still bounded by max_events.
        self.events: deque[tuple[float, Any, Any, Any]] = deque(maxlen=self.max_events)
        # O(1)-amortized aggregates for the global window on chronological
        # streams. Rebuilt/fallback scanned when events arrive out of order or
        # when feature state is restored from a checkpoint.
        self._global_window: deque[tuple[float, Any, Any, Any]] = deque()
        self._global_anchor: float | None = None
        self._global_window_valid = False
        self._global_chronological = True
        self._global_count = 0
        self._global_src_counts: dict[Any, int] = {}
        self._global_dst_counts: dict[Any, int] = {}
        self._global_proto_counts: dict[Any, int] = {}
        self.by_pair: OrderedDict[tuple[Any, Any, Any], dict[str, Any]] = OrderedDict()
        self.by_source: OrderedDict[Any, dict[str, Any]] = OrderedDict()
        self.by_dest: OrderedDict[tuple[Any, Any], dict[str, Any]] = OrderedDict()
        self.by_dns: OrderedDict[Any, dict[str, Any]] = OrderedDict()
        self.tls_fingerprints: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.tls_ja3s_fingerprints: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self.tls_client_server_pairs: OrderedDict[tuple[Any, Any], dict[str, Any]] = OrderedDict()
        self.destinations: OrderedDict[tuple[Any, Any, Any], dict[str, Any]] = OrderedDict()
        self.dns_ngrams: OrderedDict[str, int] = OrderedDict()

        self.watermark: float | None = None
        self.total_tls_flows = 0
        self.evictions = 0
        self.expired_keys = 0
        self.history_evictions = 0
        self.late_dropped = 0
        self.late_accepted = 0
        self.ngram_evictions = 0
        self.last_event_late_dropped = False
        self.last_event_late_accepted = False

    # ------------------------------------------------------------------ bounds
    def _bounds(self, mapping: OrderedDict, key: Any, factory, now: float, ttl: float) -> dict[str, Any]:
        self._evict_ttl(mapping, now, ttl)
        entry = mapping.get(key)
        if entry is None:
            entry = factory()
            entry["last_seen"] = now
            mapping[key] = entry
            while len(mapping) > self.max_keys:
                mapping.popitem(last=False)
                self.evictions += 1
        else:
            entry["last_seen"] = max(float(entry.get("last_seen", now)), now)
            mapping.move_to_end(key)
        return entry

    def _evict_ttl(self, mapping: OrderedDict, now: float, ttl: float) -> None:
        while mapping:
            first_key = next(iter(mapping))
            entry = mapping[first_key]
            if float(entry.get("last_seen", 0.0)) < now - ttl:
                mapping.popitem(last=False)
                self.expired_keys += 1
            else:
                break

    def _bounded_append(self, history: deque, item: Any) -> None:
        if len(history) >= (history.maxlen or len(history) + 1):
            self.history_evictions += 1
        history.append(item)

    def _event_epoch(self, record: dict[str, Any]) -> float:
        epoch = record.get("epoch")
        return float(epoch) if epoch is not None else 0.0

    # ------------------------------------------------- global window cache
    @staticmethod
    def _count_inc(counts: dict[Any, int], key: Any) -> None:
        counts[key] = counts.get(key, 0) + 1

    @staticmethod
    def _count_dec(counts: dict[Any, int], key: Any) -> None:
        remaining = counts.get(key, 0) - 1
        if remaining > 0:
            counts[key] = remaining
        else:
            counts.pop(key, None)

    def _reset_global_cache(self) -> None:
        self._global_window.clear()
        self._global_anchor = None
        self._global_window_valid = False
        self._global_count = 0
        self._global_src_counts = {}
        self._global_dst_counts = {}
        self._global_proto_counts = {}

    def _advance_global_window(
        self,
        ts: float,
        src: Any,
        dst: Any,
        protocol: Any,
        window: float,
    ) -> None:
        """Maintain global-window aggregates incrementally on ordered streams."""
        if not self._global_chronological:
            return
        if not self._global_window_valid:
            self._reset_global_cache()
            lower = ts - window
            for row in self.events:
                epoch = row[0]
                if not (lower <= epoch <= ts):
                    continue
                self._global_window.append(row)
                self._global_count += 1
                self._count_inc(self._global_src_counts, row[1])
                if row[2] is not None:
                    self._count_inc(self._global_dst_counts, row[2])
                if row[3] is not None:
                    self._count_inc(self._global_proto_counts, row[3])
            self._global_anchor = ts
            self._global_window_valid = True
            return

        row = (ts, src, dst, protocol)
        self._global_window.append(row)
        self._global_count += 1
        self._count_inc(self._global_src_counts, src)
        if dst is not None:
            self._count_inc(self._global_dst_counts, dst)
        if protocol is not None:
            self._count_inc(self._global_proto_counts, protocol)

        lower = ts - window
        max_rows = len(self.events)
        while self._global_window:
            first = self._global_window[0]
            if first[0] < lower or len(self._global_window) > max_rows:
                self._global_window.popleft()
                self._global_count -= 1
                self._count_dec(self._global_src_counts, first[1])
                if first[2] is not None:
                    self._count_dec(self._global_dst_counts, first[2])
                if first[3] is not None:
                    self._count_dec(self._global_proto_counts, first[3])
            else:
                break
        self._global_anchor = ts

    def _prune_records(self, records: deque, cutoff: float) -> None:
        """Drop records that can no longer fall inside any future event-time window."""
        while records and self._event_epoch(records[0]) < cutoff:
            records.popleft()

    def _append_record(self, state: dict[str, Any], record: dict[str, Any]) -> None:
        """Append to a bounded time-ordered record deque and track sortedness."""
        records = state["records"]
        if records and float(records[-1].get("epoch", 0.0)) > float(record["epoch"]):
            state["sorted"] = False
        self._bounded_append(records, record)

    def _retention_cutoff(self, max_window: float) -> float | None:
        if self.watermark is None:
            return None
        return self.watermark - self.max_lateness_seconds - max_window

    # ------------------------------------------------------------------- update
    def add(self, event: Any) -> dict[str, Any]:
        ts = _epoch(event)
        self.last_event_late_dropped = False
        self.last_event_late_accepted = False
        if self.watermark is not None and ts < self.watermark - self.max_lateness_seconds:
            self.late_dropped += 1
            self.last_event_late_dropped = True
            snapshot = self._snapshot(event, ts, update_ngrams=False)
            snapshot["late_dropped"] = True
            snapshot["late_accepted"] = False
            return snapshot
        if self.watermark is not None and ts < self.watermark:
            self.late_accepted += 1
            self.last_event_late_accepted = True
            # Out-of-order arrival breaks the chronological rolling cache;
            # fall back to the exact bounded-event scan for this instance.
            self._global_chronological = False
            self._global_window_valid = False
        if self.watermark is None or ts > self.watermark:
            self.watermark = ts

        anchor = ts
        src = event.get("src_ip")
        dst = event.get("dst_ip")
        dst_port = event.get("dst_port")
        pair_key = (src, dst, dst_port)
        dest_key = (src, dst, dst_port)

        # Destination novelty is evaluated before recording the current event.
        self._evict_ttl(self.destinations, ts, self.config.destination_ttl_seconds or self.ttl_seconds)
        destination_novel = dest_key not in self.destinations
        observed = self._bounds(
            self.destinations, dest_key,
            lambda: {"first_seen": ts, "last_seen": ts},
            ts, self.config.destination_ttl_seconds or self.ttl_seconds,
        )
        observed["first_seen"] = min(float(observed.get("first_seen", ts)), ts)
        observed["last_seen"] = max(float(observed.get("last_seen", ts)), ts)

        global_window = max(self.config.ddos_windows) if self.config.ddos_windows else 60.0
        max_source_window = max(
            tuple(self.config.scan_windows) + tuple(self.config.exfil_windows)
        ) if (self.config.scan_windows or self.config.exfil_windows) else 300.0
        max_dns_window = max(self.config.dns_windows) if self.config.dns_windows else 300.0
        global_cutoff = self._retention_cutoff(global_window)
        source_cutoff = self._retention_cutoff(max_source_window)
        dns_cutoff = self._retention_cutoff(max_dns_window)
        dest_cutoff = self._retention_cutoff(global_window)

        pure_ack = is_pure_ack(event)

        # Pair / beacon state (ignore pure TCP ACK chatter for periodicity)
        pair_state = self._bounds(
            self.by_pair, pair_key,
            lambda: {"times": deque(maxlen=self.config.max_pair_history),
                     "bytes_out": deque(maxlen=self.config.max_pair_history),
                     "packets": deque(maxlen=self.config.max_pair_history),
                     "first_seen": ts},
            ts, self.ttl_seconds,
        )
        pair_state["first_seen"] = min(float(pair_state.get("first_seen", ts)), ts)
        if not pure_ack:
            self._bounded_append(pair_state["times"], ts)
            self._bounded_append(pair_state["bytes_out"], event.get("bytes_out"))
            self._bounded_append(pair_state["packets"], event.get("packets"))

        # Source state (scan fan-out + exfil windows + baseline deviation)
        source_state = self._bounds(
            self.by_source, src,
            lambda: {
                "records": deque(maxlen=self.config.max_source_history),
                "sorted": True,
                "first_seen": ts,
                "baseline_count": 0,
                "baseline_mean": 0.0,
                "baseline_m2": 0.0,
            },
            ts, self.ttl_seconds,
        )
        source_state["first_seen"] = min(float(source_state.get("first_seen", ts)), ts)
        baseline_deviation = None
        bytes_out = event.get("bytes_out")
        if bytes_out is not None and source_state["baseline_count"] >= 3:
            variance = source_state["baseline_m2"] / max(1, source_state["baseline_count"] - 1)
            std = variance ** 0.5
            if std > 0:
                baseline_deviation = round((float(bytes_out) - source_state["baseline_mean"]) / std, 4)
        if bytes_out is not None:
            count = source_state["baseline_count"] + 1
            delta = float(bytes_out) - source_state["baseline_mean"]
            mean = source_state["baseline_mean"] + delta / count
            delta2 = float(bytes_out) - mean
            source_state["baseline_m2"] += delta * delta2
            source_state["baseline_mean"] = mean
            source_state["baseline_count"] = count
        self._append_record(source_state, {
            "epoch": ts,
            "dst_ip": dst,
            "dst_port": dst_port,
            "bytes_out": bytes_out,
            "bytes_in": event.get("bytes_in"),
            "packets": event.get("packets"),
            "duration_ms": event.get("duration_ms"),
            "connection_outcome": event.get("connection_outcome"),
            "protocol": event.get("protocol"),
            "pure_ack": pure_ack,
        })
        if source_cutoff is not None:
            self._prune_records(source_state["records"], source_cutoff)

        # Destination/protocol state for DDoS windows
        dest_proto_state = self._bounds(
            self.by_dest, (dst, event.get("protocol")),
            lambda: {"records": deque(maxlen=self.config.max_dest_history), "sorted": True, "first_seen": ts},
            ts, self.ttl_seconds,
        )
        dest_proto_state["first_seen"] = min(float(dest_proto_state.get("first_seen", ts)), ts)
        self._append_record(dest_proto_state, {
            "epoch": ts,
            "src_ip": src,
            "bytes_out": event.get("bytes_out"),
            "bytes_in": event.get("bytes_in"),
            "packets": event.get("packets"),
            "syn": event.get("syn"),
            "protocol": event.get("protocol"),
        })
        if dest_cutoff is not None:
            self._prune_records(dest_proto_state["records"], dest_cutoff)

        # DNS state
        query_name = event.get("query_name")
        if query_name is not None:
            dns_state = self._bounds(
                self.by_dns, src,
                lambda: {"records": deque(maxlen=self.config.max_dns_history), "sorted": True, "first_seen": ts},
                ts, self.ttl_seconds,
            )
            dns_state["first_seen"] = min(float(dns_state.get("first_seen", ts)), ts)
            self._append_record(dns_state, {
                "epoch": ts,
                "query_name": query_name,
                "record_type": event.get("record_type"),
                "bytes_out": event.get("bytes_out"),
                "bytes_in": event.get("bytes_in"),
            })
            if dns_cutoff is not None:
                self._prune_records(dns_state["records"], dns_cutoff)

        # TLS fingerprint prevalence/state (JA3/JA4 client + JA3S server correlation)
        fingerprint = event.get("tls_fingerprint") or event.get("tls_ja4")
        ja4 = event.get("tls_ja4")
        ja3s = event.get("tls_ja3s")
        fingerprint_seen_count = 0
        fingerprint_first_seen = None
        if fingerprint is not None:
            self._evict_ttl(self.tls_fingerprints, ts, self.ttl_seconds)
            existing = self.tls_fingerprints.get(fingerprint)
            if existing is not None:
                fingerprint_seen_count = int(existing["count"])
                fingerprint_first_seen = float(existing["first_seen"])
                existing["count"] = fingerprint_seen_count + 1
                existing["last_seen"] = max(float(existing["last_seen"]), ts)
                self.tls_fingerprints.move_to_end(fingerprint)
            else:
                fingerprint_first_seen = ts
                self.tls_fingerprints[fingerprint] = {"count": 1, "first_seen": ts, "last_seen": ts}
                while len(self.tls_fingerprints) > self.max_keys:
                    self.tls_fingerprints.popitem(last=False)
                    self.evictions += 1
            self.total_tls_flows += 1
            if src is not None and dst is not None:
                self._evict_ttl(self.tls_client_server_pairs, ts, self.ttl_seconds)
                self.tls_client_server_pairs[(src, dst)] = {
                    "client_fp": ja4 or fingerprint,
                    "last_seen": ts,
                }
                self.tls_client_server_pairs.move_to_end((src, dst))
                while len(self.tls_client_server_pairs) > self.max_keys:
                    self.tls_client_server_pairs.popitem(last=False)
                    self.evictions += 1

        ja3s_seen_count = 0
        correlated_client_fp: str | None = None
        pair_novel: bool | None = None
        if ja3s is not None:
            self._evict_ttl(self.tls_ja3s_fingerprints, ts, self.ttl_seconds)
            existing_s = self.tls_ja3s_fingerprints.get(ja3s)
            if existing_s is not None:
                ja3s_seen_count = int(existing_s["count"])
                existing_s["count"] = ja3s_seen_count + 1
                existing_s["last_seen"] = max(float(existing_s["last_seen"]), ts)
                self.tls_ja3s_fingerprints.move_to_end(ja3s)
            else:
                self.tls_ja3s_fingerprints[ja3s] = {"count": 1, "first_seen": ts, "last_seen": ts}
                while len(self.tls_ja3s_fingerprints) > self.max_keys:
                    self.tls_ja3s_fingerprints.popitem(last=False)
                    self.evictions += 1
            self.total_tls_flows += 1
            if src is not None and dst is not None:
                client_state = self.tls_client_server_pairs.get((dst, src))
                if client_state is not None:
                    correlated_client_fp = client_state.get("client_fp")
                    pair_key = f"{correlated_client_fp}|{ja3s}"
                    pair_novel = pair_key not in self.tls_ja3s_fingerprints
                    self.tls_ja3s_fingerprints[pair_key] = {
                        "count": int((self.tls_ja3s_fingerprints.get(pair_key) or {}).get("count", 0)) + 1,
                        "first_seen": ts,
                        "last_seen": ts,
                    }
                    while len(self.tls_ja3s_fingerprints) > self.max_keys:
                        self.tls_ja3s_fingerprints.popitem(last=False)
                        self.evictions += 1
        self.events.append((ts, src, dst, event.get("protocol")))
        if global_cutoff is not None:
            while self.events and self.events[0][0] < global_cutoff:
                self.events.popleft()
        self._advance_global_window(ts, src, dst, event.get("protocol"), global_window)

        snapshot = self._snapshot(event, anchor)
        snapshot["late_dropped"] = False
        snapshot["late_accepted"] = self.last_event_late_accepted
        snapshot["destination_novel"] = destination_novel
        snapshot["baseline_deviation"] = baseline_deviation
        snapshot["tls_fingerprint_seen_count"] = fingerprint_seen_count
        snapshot["tls_fingerprint_first_seen"] = fingerprint_seen_count == 0 and fingerprint is not None
        snapshot["tls_ja4"] = ja4
        snapshot["tls_ja3s"] = ja3s
        snapshot["tls_ja3s_first_seen"] = ja3s_seen_count == 0 and ja3s is not None
        snapshot["tls_ja3s_prevalence"] = (
            round((ja3s_seen_count + 1) / max(1, self.total_tls_flows), 6) if ja3s is not None else None
        )
        snapshot["tls_correlated_client_fp"] = correlated_client_fp
        snapshot["tls_client_server_pair_novel"] = pair_novel
        if fingerprint is not None:
            total = max(1, self.total_tls_flows)
            snapshot["tls_fingerprint_prevalence"] = round((fingerprint_seen_count + 1) / total, 6)
            snapshot["tls_fingerprint_first_seen_epoch"] = fingerprint_first_seen
        else:
            snapshot["tls_fingerprint_prevalence"] = None
            snapshot["tls_fingerprint_first_seen_epoch"] = None
        return snapshot

    # ----------------------------------------------------------------- snapshot
    def _snapshot(self, event: Any, anchor: float, *, update_ngrams: bool = True) -> dict[str, Any]:
        src = event.get("src_ip")
        dst = event.get("dst_ip")
        dst_port = event.get("dst_port")

        def sorted_rows(records, sorted_flag: bool = True) -> list[dict[str, Any]]:
            rows = list(records)
            if not sorted_flag and len(rows) > 1:
                rows.sort(key=lambda r: r["epoch"])
            return rows

        def within(rows: list[dict[str, Any]], window: float | None) -> list[dict[str, Any]]:
            if window is None or not rows:
                return []
            lower = anchor - window
            start = bisect_left(rows, lower, key=lambda r: r["epoch"])
            end = bisect_right(rows, anchor, key=lambda r: r["epoch"])
            return rows[start:end]

        # Global rolling window (60s): event count, unique sources/entropy, protocol mix
        global_window = max(self.config.ddos_windows) if self.config.ddos_windows else 60.0
        if (
            self._global_window_valid
            and self._global_chronological
            and self._global_anchor == anchor
        ):
            window_count = self._global_count
            if self._global_window:
                window_first: float | None = self._global_window[0][0]
                window_last: float | None = self._global_window[-1][0]
            else:
                window_first = anchor
                window_last = anchor
            source_counts = self._global_src_counts
            protocol_counts = self._global_proto_counts
            dst_counts = self._global_dst_counts
        else:
            lower_bound = anchor - global_window
            window_count = 0
            window_first = None
            window_last = None
            source_counts = {}
            protocol_counts = {}
            dst_counts = {}
            for row in self.events:
                epoch = row[0]
                if not (lower_bound <= epoch <= anchor):
                    continue
                window_count += 1
                if window_first is None or epoch < window_first:
                    window_first = epoch
                if window_last is None or epoch > window_last:
                    window_last = epoch
                src_value = row[1]
                source_counts[src_value] = source_counts.get(src_value, 0) + 1
                dst_value = row[2]
                if dst_value is not None:
                    dst_counts[dst_value] = dst_counts.get(dst_value, 0) + 1
                protocol_value = row[3]
                if protocol_value is not None:
                    protocol_counts[protocol_value] = protocol_counts.get(protocol_value, 0) + 1
            if window_first is None:
                window_first = anchor
            if window_last is None:
                window_last = anchor
        source_entropy = _entropy_from_counts(source_counts, window_count)
        if None in source_counts:
            unique_counts = {k: v for k, v in source_counts.items() if k is not None}
            non_null_sources = window_count - source_counts[None]
        else:
            unique_counts = source_counts
            non_null_sources = window_count
        global_unique_sources, global_unique_is_estimate = _unique_from_counts(
            unique_counts,
            non_null_sources,
            threshold=self.config.sketch_threshold,
            bits=self.config.sketch_bits,
        )
        protocol_total = sum(protocol_counts.values())
        protocol_mix = {
            str(k): round(v / protocol_total, 4)
            for k, v in sorted(protocol_counts.items(), key=lambda item: str(item[0]))
        } if protocol_total else {}
        top_destination_concentration = round(max(dst_counts.values()) / window_count, 4) if window_count and dst_counts else None

        # DDoS destination/protocol window metrics
        dest_state = self.by_dest.get((dst, event.get("protocol")))
        dest_records = (
            sorted_rows(dest_state["records"], dest_state.get("sorted", True))
            if dest_state else []
        )
        ddos_windows: dict[str, dict[str, Any]] = {}
        max_flows_per_sec = 0.0
        max_packets_per_sec = None
        max_bytes_per_sec = None
        syn_total = 0
        syn_present = 0
        long_window = max(self.config.ddos_windows) if self.config.ddos_windows else 60.0
        long_count = 0
        for window in self.config.ddos_windows:
            label = f"{int(window) if float(window).is_integer() else window}s"
            rows = within(dest_records, window)
            count = len(rows)
            if window == long_window:
                long_count = count
            if not rows:
                ddos_windows[label] = {
                    "flows": 0,
                    "flows_per_sec": 0.0,
                    "unique_sources": 0,
                    "unique_sources_is_estimate": False,
                    "source_entropy": 0.0,
                    "packets_per_sec": None,
                    "bytes_per_sec": None,
                }
                continue
            flows_per_sec = round(count / window, 4) if window > 0 else 0.0
            max_flows_per_sec = max(max_flows_per_sec, flows_per_sec)
            packets_sum = 0.0
            packets_seen = False
            bytes_sum = 0.0
            bytes_seen = False
            window_source_counts: dict[Any, int] = {}
            window_source_total = 0
            for row in rows:
                packets_value = row.get("packets")
                if packets_value is not None:
                    packets_sum += float(packets_value)
                    packets_seen = True
                bytes_out_value = row.get("bytes_out")
                bytes_in_value = row.get("bytes_in")
                if bytes_out_value is not None or bytes_in_value is not None:
                    bytes_sum += float(bytes_out_value or 0.0) + float(bytes_in_value or 0.0)
                    bytes_seen = True
                source_value = row.get("src_ip")
                if source_value is not None:
                    window_source_counts[source_value] = (
                        window_source_counts.get(source_value, 0) + 1
                    )
                    window_source_total += 1
                syn_value = row.get("syn")
                if syn_value is not None:
                    syn_present += 1
                    if syn_value:
                        syn_total += 1
            packets_per_sec = round(packets_sum / window, 4) if packets_seen and window > 0 else None
            bytes_per_sec = round(bytes_sum / window, 4) if bytes_seen and window > 0 else None
            if packets_per_sec is not None:
                max_packets_per_sec = packets_per_sec if max_packets_per_sec is None else max(max_packets_per_sec, packets_per_sec)
            if bytes_per_sec is not None:
                max_bytes_per_sec = bytes_per_sec if max_bytes_per_sec is None else max(max_bytes_per_sec, bytes_per_sec)
            window_unique_sources, window_unique_is_estimate = _unique_from_counts(
                window_source_counts,
                window_source_total,
                threshold=self.config.sketch_threshold,
                bits=self.config.sketch_bits,
            )
            ddos_windows[label] = {
                "flows": count,
                "flows_per_sec": flows_per_sec,
                "unique_sources": window_unique_sources,
                "unique_sources_is_estimate": window_unique_is_estimate,
                "source_entropy": round(
                    _entropy_from_counts(window_source_counts, window_source_total), 4
                ),
                "packets_per_sec": packets_per_sec,
                "bytes_per_sec": bytes_per_sec,
            }
        long_rate = long_count / long_window if long_window > 0 else 0.0
        rate_change_vs_baseline = round(max_flows_per_sec / long_rate, 4) if long_rate > 0 and max_flows_per_sec > 0 else None
        syn_ratio = round(syn_total / syn_present, 4) if syn_present else None

        # Pair / beacon features
        pair_state = self.by_pair.get((src, dst, dst_port))
        pair_count = 0
        pair_gaps: list[float] = []
        tod_counts: dict[int, int] = {}
        previous_time: float | None = None
        for t in (pair_state["times"] if pair_state else ()):
            if t > anchor:
                continue
            pair_count += 1
            if previous_time is not None:
                pair_gaps.append(t - previous_time)
            previous_time = t
            hour = int((t % 86400) // 3600)
            tod_counts[hour] = tod_counts.get(hour, 0) + 1
        gap_mean, gap_std = _mean_std(pair_gaps)
        pair_cv = (
            None if len(pair_gaps) < 2 or gap_std is None or gap_mean is None
            else (0.0 if gap_mean == 0 else gap_std / abs(gap_mean))
        )
        pair_autocorr = _periodicity_autocorr(pair_gaps)
        pair_mad_ratio = _gap_mad_ratio(pair_gaps)
        pair_bytes = [float(v) for v in pair_state["bytes_out"] if v is not None] if pair_state else []
        pair_packets = [float(v) for v in pair_state["packets"] if v is not None] if pair_state else []
        pair_bytes_cv = _cv(pair_bytes)
        pair_packets_cv = _cv(pair_packets)
        tod_consistency = (
            round(max(tod_counts.values()) / pair_count, 4) if pair_count and tod_counts else None
        )

        # Source fan-out / scan / exfil features
        source_state = self.by_source.get(src)
        source_records = (
            sorted_rows(source_state["records"], source_state.get("sorted", True))
            if source_state else []
        )
        scan_by_window: dict[str, dict[str, Any]] = {}
        exfil_by_window: dict[str, dict[str, Any]] = {}
        max_hosts = 0
        max_ports = 0
        max_services = 0
        max_fanout_rate = 0.0

        all_outcome_total = 0
        all_failures = 0
        source_destinations: set[Any] = set()
        for row in source_records:
            outcome = row["connection_outcome"]
            if outcome is not None:
                all_outcome_total += 1
                if str(outcome).lower() in OUTCOME_FAILURES:
                    all_failures += 1
            dst_value = row["dst_ip"]
            if dst_value is not None:
                source_destinations.add(dst_value)
        connection_failure_ratio = (
            round(all_failures / all_outcome_total, 4) if all_outcome_total else None
        )

        scan_windows = tuple(self.config.scan_windows)
        exfil_windows = tuple(self.config.exfil_windows)
        all_windows = sorted(set(scan_windows) | set(exfil_windows))

        def _empty_scan_entry() -> dict[str, Any]:
            return {
                "unique_hosts": 0,
                "unique_ports": 0,
                "distinct_services": 0,
                "connection_failure_ratio": None,
            }

        def _empty_exfil_entry(window: float) -> dict[str, Any]:
            return {
                "bytes_out": None,
                "bytes_in": None,
                "out_in_ratio": None,
                "outbound_rate_bytes_per_s": None,
                "large_flow_count": 0,
                "window_seconds": window,
                "missing_bytes_out": 0,
                "missing_bytes_in": 0,
            }

        def _window_label(w: float) -> str:
            return f"{int(w) if float(w).is_integer() else w}s"

        if all_windows and source_records:
            # Windows are nested age thresholds, so one descending pass over the
            # rows in [anchor - max_window, anchor] produces every scan/exfil
            # snapshot without re-scanning the bounded history per window.
            end = bisect_right(source_records, anchor, key=lambda r: r["epoch"])
            hosts_set: set[Any] = set()
            ports_set: set[Any] = set()
            services_set: set[Any] = set()
            outcome_total = 0
            failures = 0
            exfil_rows = 0
            out_count = 0
            in_count = 0
            out_sum = 0.0
            in_sum = 0.0
            large_flows = 0
            window_index = 0

            def _close_window(w: float) -> None:
                nonlocal max_hosts, max_ports, max_services, max_fanout_rate
                label = _window_label(w)
                if w in scan_windows and label not in scan_by_window:
                    window_hosts = len(hosts_set)
                    window_ports = len(ports_set)
                    window_services = len(services_set)
                    max_hosts = max(max_hosts, window_hosts)
                    max_ports = max(max_ports, window_ports)
                    max_services = max(max_services, window_services)
                    max_fanout_rate = max(max_fanout_rate, window_hosts / w if w > 0 else 0.0)
                    scan_by_window[label] = {
                        "unique_hosts": window_hosts,
                        "unique_ports": window_ports,
                        "distinct_services": window_services,
                        "connection_failure_ratio": round(failures / outcome_total, 4) if outcome_total else None,
                    }
                if w in exfil_windows and label not in exfil_by_window:
                    out_complete = out_count == exfil_rows and out_count > 0
                    in_complete = in_count == exfil_rows and in_count > 0
                    out_val = out_sum if out_count else None
                    in_val = in_sum if in_count else None
                    ratio = round(out_val / max(in_val, 1.0), 4) if (out_complete and in_complete and out_val is not None and in_val is not None) else None
                    rate = round(out_val / w, 4) if (out_complete and out_val is not None and w > 0) else None
                    exfil_by_window[label] = {
                        "bytes_out": out_val,
                        "bytes_in": in_val,
                        "out_in_ratio": ratio,
                        "outbound_rate_bytes_per_s": rate,
                        "large_flow_count": large_flows,
                        "window_seconds": w,
                        "missing_bytes_out": exfil_rows - out_count,
                        "missing_bytes_in": exfil_rows - in_count,
                    }

            idx = end - 1
            while idx >= 0:
                row = source_records[idx]
                epoch = row["epoch"]
                while window_index < len(all_windows) and epoch < anchor - all_windows[window_index]:
                    _close_window(all_windows[window_index])
                    window_index += 1
                if window_index >= len(all_windows):
                    break
                idx -= 1
                if not row["pure_ack"]:
                    dst_value = row["dst_ip"]
                    if dst_value is not None:
                        hosts_set.add(dst_value)
                    port_value = row["dst_port"]
                    if port_value is not None:
                        ports_set.add(port_value)
                        services_set.add(SERVICE_PORTS.get(port_value, f"port-{port_value}"))
                    outcome = row["connection_outcome"]
                    if outcome is not None:
                        outcome_total += 1
                        if str(outcome).lower() in OUTCOME_FAILURES:
                            failures += 1
                exfil_rows += 1
                bytes_out_value = row["bytes_out"]
                if bytes_out_value is not None:
                    float_out = float(bytes_out_value)
                    out_count += 1
                    out_sum += float_out
                    if float_out >= 100000:
                        large_flows += 1
                bytes_in_value = row["bytes_in"]
                if bytes_in_value is not None:
                    in_count += 1
                    in_sum += float(bytes_in_value)
            while window_index < len(all_windows):
                _close_window(all_windows[window_index])
                window_index += 1
        else:
            for w in scan_windows:
                scan_by_window[_window_label(w)] = _empty_scan_entry()
            for w in exfil_windows:
                exfil_by_window[_window_label(w)] = _empty_exfil_entry(w)

        chosen_exfil: dict[str, Any] = {}
        for window in exfil_windows:
            if int(window) == 300:
                chosen_exfil = exfil_by_window.get(_window_label(window), {})
        if not chosen_exfil and exfil_windows:
            largest = max(exfil_windows)
            chosen_exfil = exfil_by_window.get(_window_label(largest), {})

        event_bytes_out = event.get("bytes_out")
        event_bytes_in = event.get("bytes_in")
        out_in_byte_ratio = None
        if event_bytes_out is not None and event_bytes_in is not None:
            out_in_byte_ratio = round(float(event_bytes_out) / max(float(event_bytes_in), 1.0), 4)

        # DNS features
        query_name = event.get("query_name")
        dns_query_length = len(query_name) if query_name is not None else None
        dns_query_entropy = round(char_entropy(query_name), 4) if query_name is not None else None
        labels = [label for label in (query_name or "").lower().split(".") if label]
        dns_label_count = len(labels) if query_name is not None else None
        dns_max_label_length = max((len(label) for label in labels), default=0) if query_name is not None else None
        dns_ngram_rarity = None
        if query_name is not None:
            lowered = query_name.lower()
            trigrams = [lowered[i:i + 3] for i in range(max(0, len(lowered) - 2))]
            if trigrams:
                unseen = sum(1 for gram in trigrams if gram not in self.dns_ngrams)
                dns_ngram_rarity = round(unseen / len(trigrams), 4)
            else:
                dns_ngram_rarity = 0.0
            if update_ngrams:
                for gram in trigrams:
                    if gram in self.dns_ngrams:
                        self.dns_ngrams[gram] += 1
                        self.dns_ngrams.move_to_end(gram)
                    else:
                        self.dns_ngrams[gram] = 1
                        while len(self.dns_ngrams) > self.config.dns_ngram_max_keys:
                            self.dns_ngrams.popitem(last=False)
                            self.ngram_evictions += 1
                            self.evictions += 1
        dns_state = self.by_dns.get(src)
        dns_records = (
            sorted_rows(dns_state["records"], dns_state.get("sorted", True))
            if dns_state else []
        )
        dns_window = max(self.config.dns_windows) if self.config.dns_windows else 300.0
        dns_rows = within(dns_records, dns_window)
        if dns_rows:
            record_types = [r.get("record_type") for r in dns_rows if r.get("record_type") is not None]
            rt_counts = Counter(record_types)
            record_type_mix = {str(k): round(v / len(record_types), 4) for k, v in rt_counts.items()} if record_types else {}
            subdomains = set()
            for r in dns_rows:
                qname = r.get("query_name")
                if qname:
                    first = qname.lower().split(".")[0]
                    subdomains.add(first)
        else:
            record_type_mix = {}
            subdomains = set()
        one_min = 60.0
        dns_60s = within(dns_records, one_min)
        dns_response_asymmetry = None
        if dns_60s:
            out_vals = [r["bytes_out"] for r in dns_60s if r.get("bytes_out") is not None]
            in_vals = [r["bytes_in"] for r in dns_60s if r.get("bytes_in") is not None]
            if len(out_vals) == len(dns_60s) and len(in_vals) == len(dns_60s):
                dns_response_asymmetry = round(
                    sum(float(v) for v in in_vals) / max(sum(float(v) for v in out_vals), 1.0), 4
                )

        # TLS metadata summaries
        tls_fingerprint = event.get("tls_fingerprint")
        tls_fingerprint_rare_flag = event.get("tls_fingerprint_rare")
        pair_bytes_packets = None
        if pair_packets and pair_bytes and len(pair_bytes) == len(pair_packets):
            pair_bytes_packets = round(sum(pair_bytes) / max(sum(pair_packets), 1.0), 4)
        packet_size_mean = packet_size_cv = None
        if event.get("packet_sizes"):
            sizes = [float(x) for x in event.get("packet_sizes")]
            packet_size_mean, packet_size_std = _mean_std(sizes)
            packet_size_cv = _cv(sizes)
            if packet_size_mean is not None:
                packet_size_mean = round(packet_size_mean, 4)
            if packet_size_cv is not None:
                packet_size_cv = round(packet_size_cv, 4)

        missing_fields = list(event.missing_fields) if hasattr(event, "missing_fields") else []

        snapshot: dict[str, Any] = {
            # legacy-compatible keys
            "window_event_count": window_count,
            "unique_sources": global_unique_sources,
            "unique_sources_is_estimate": global_unique_is_estimate,
            "source_entropy": round(source_entropy, 4),
            "source_host_fanout": max_hosts,
            "source_port_fanout": max_ports,
            "pair_interarrival_mean_s": round(gap_mean, 4) if gap_mean is not None else 0.0,
            "pair_interarrival_cv": round(pair_cv, 4) if pair_cv is not None else 0.0,
            "out_in_byte_ratio": out_in_byte_ratio,
            "dns_query_length": dns_query_length,
            "dns_query_entropy": dns_query_entropy,
            "tls_fingerprint": tls_fingerprint,
            # global/window metadata
            "window_seconds": global_window,
            "window_first_epoch": window_first,
            "window_last_epoch": window_last,
            "protocol_mix": protocol_mix,
            "top_destination_concentration": top_destination_concentration,
            # DDoS
            "ddos_windows": ddos_windows,
            "flows_per_sec": max_flows_per_sec,
            "packets_per_sec": max_packets_per_sec,
            "bytes_per_sec": max_bytes_per_sec,
            "rate_change_vs_baseline": rate_change_vs_baseline,
            "syn_ratio": syn_ratio,
            # beacon
            "pair_flow_count": pair_count,
            "pair_interarrival_std_s": round(gap_std, 4) if gap_std is not None else None,
            "pair_interval_regularity": round(max(0.0, 1.0 - pair_cv), 4) if pair_cv is not None else None,
            "pair_interval_autocorr": pair_autocorr,
            "pair_gap_mad_ratio": pair_mad_ratio,
            "pair_bytes_cv": round(pair_bytes_cv, 4) if pair_bytes_cv is not None else None,
            "pair_packets_cv": round(pair_packets_cv, 4) if pair_packets_cv is not None else None,
            "pair_time_of_day_consistency": tod_consistency,
            "destination_set_size": len(source_destinations),
            "pair_first_seen_epoch": float(pair_state.get("first_seen", anchor)) if pair_state else anchor,
            # scan
            "scan_by_window": scan_by_window,
            "source_fanout_rate_per_s": round(max_fanout_rate, 4),
            "source_distinct_services": max_services,
            "connection_failure_ratio": connection_failure_ratio,
            # exfil
            "exfil_by_window": exfil_by_window,
            "sustained_bytes_out": chosen_exfil.get("bytes_out"),
            "sustained_bytes_in": chosen_exfil.get("bytes_in"),
            "sustained_out_in_ratio": chosen_exfil.get("out_in_ratio"),
            "sustained_outbound_rate_bytes_per_s": chosen_exfil.get("outbound_rate_bytes_per_s"),
            "large_flow_count": chosen_exfil.get("large_flow_count"),
            "sustained_window_seconds": chosen_exfil.get("window_seconds"),
            # DNS
            "dns_label_count": dns_label_count,
            "dns_max_label_length": dns_max_label_length,
            "dns_ngram_rarity": dns_ngram_rarity,
            "dns_unique_subdomains": len(subdomains),
            "dns_record_type_mix": record_type_mix,
            "dns_queries_per_minute": len(dns_60s),
            "dns_response_asymmetry": dns_response_asymmetry,
            "dns_window_seconds": dns_window,
            # TLS
            "tls_fingerprint_rare": tls_fingerprint_rare_flag,
            "tls_version": event.get("tls_version"),
            "tls_timing_cv": round(pair_cv, 4) if pair_cv is not None else None,
            "tls_packet_size_summary": {
                "bytes_per_packet": pair_bytes_packets,
                "packet_size_mean": packet_size_mean,
                "packet_size_cv": packet_size_cv,
            },
            # context
            "missing_fields": missing_fields,
            "late_dropped": False,
            "late_accepted": False,
            "destination_novel": False,
            "baseline_deviation": None,
            "src_ip": src,
            "dst_ip": dst,
            "dst_port": dst_port,
        }
        return snapshot

    # ------------------------------------------------------------------- stats
    def stats(self) -> dict[str, Any]:
        return {
            "events": len(self.events),
            "pairs": len(self.by_pair),
            "sources": len(self.by_source),
            "destinations_tracked": len(self.destinations),
            "dest_proto": len(self.by_dest),
            "dns_clients": len(self.by_dns),
            "tls_fingerprints": len(self.tls_fingerprints),
            "dns_ngrams": len(self.dns_ngrams),
            "evictions": self.evictions,
            "expired_keys": self.expired_keys,
            "history_evictions": self.history_evictions,
            "ngram_evictions": self.ngram_evictions,
            "late_dropped": self.late_dropped,
            "late_accepted": self.late_accepted,
            "watermark": self.watermark,
            "max_events": self.max_events,
            "max_keys": self.max_keys,
            "max_fanout": self.max_fanout,
            "ttl_seconds": self.ttl_seconds,
            "max_lateness_seconds": self.max_lateness_seconds,
        }

    # ------------------------------------------------------------- persistence
    def to_payload(self) -> dict[str, Any]:
        """Serialize all bounded feature state for pipeline checkpointing."""
        return {
            "version": FEATURE_STATE_VERSION,
            "config": feature_config_to_dict(self.config),
            "max_events": self.max_events,
            "max_keys": self.max_keys,
            "max_fanout": self.max_fanout,
            "events": [list(row) for row in self.events],
            "by_pair": [
                {
                    "key": list(key),
                    "first_seen": entry.get("first_seen"),
                    "times": list(entry.get("times") or []),
                    "bytes_out": list(entry.get("bytes_out") or []),
                    "packets": list(entry.get("packets") or []),
                    "last_seen": entry.get("last_seen"),
                }
                for key, entry in self.by_pair.items()
            ],
            "by_source": [
                {
                    "key": key,
                    "records": list(entry.get("records") or []),
                    "sorted": bool(entry.get("sorted", True)),
                    "first_seen": entry.get("first_seen"),
                    "baseline_count": entry.get("baseline_count", 0),
                    "baseline_mean": entry.get("baseline_mean", 0.0),
                    "baseline_m2": entry.get("baseline_m2", 0.0),
                    "last_seen": entry.get("last_seen"),
                }
                for key, entry in self.by_source.items()
            ],
            "by_dest": [
                {
                    "key": list(key),
                    "records": list(entry.get("records") or []),
                    "sorted": bool(entry.get("sorted", True)),
                    "first_seen": entry.get("first_seen"),
                    "last_seen": entry.get("last_seen"),
                }
                for key, entry in self.by_dest.items()
            ],
            "by_dns": [
                {
                    "key": key,
                    "records": list(entry.get("records") or []),
                    "sorted": bool(entry.get("sorted", True)),
                    "first_seen": entry.get("first_seen"),
                    "last_seen": entry.get("last_seen"),
                }
                for key, entry in self.by_dns.items()
            ],
            "tls_fingerprints": [
                {"key": key, "entry": dict(entry)}
                for key, entry in self.tls_fingerprints.items()
            ],
            "tls_ja3s_fingerprints": [
                {"key": key, "entry": dict(entry)}
                for key, entry in self.tls_ja3s_fingerprints.items()
            ],
            "tls_client_server_pairs": [
                {"key": list(key), "entry": dict(entry)}
                for key, entry in self.tls_client_server_pairs.items()
            ],
            "destinations": [
                {"key": list(key), "entry": dict(entry)}
                for key, entry in self.destinations.items()
            ],
            "dns_ngrams": [[gram, count] for gram, count in self.dns_ngrams.items()],
            "watermark": self.watermark,
            "total_tls_flows": self.total_tls_flows,
            "evictions": self.evictions,
            "expired_keys": self.expired_keys,
            "history_evictions": self.history_evictions,
            "late_dropped": self.late_dropped,
            "late_accepted": self.late_accepted,
            "ngram_evictions": self.ngram_evictions,
            "last_event_late_dropped": self.last_event_late_dropped,
            "last_event_late_accepted": self.last_event_late_accepted,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "RollingFeatures":
        version = payload.get("version")
        if version != FEATURE_STATE_VERSION:
            raise ValueError(
                f"unsupported feature state version: {version!r}"
            )
        config = feature_config_from_dict(payload.get("config"))
        features = cls(config=config)
        features.max_events = int(payload.get("max_events", features.max_events))
        features.max_keys = int(payload.get("max_keys", features.max_keys))
        features.max_fanout = int(payload.get("max_fanout", features.max_fanout))
        global_max = features.max_events
        features.events = deque(
            (tuple(row) for row in payload.get("events", [])),
            maxlen=global_max,
        )
        # Restored instances scan from the exact bounded event log.
        features._reset_global_cache()
        features._global_chronological = False
        for item in payload.get("by_pair", []):
            key = tuple(item.get("key") or [])
            features.by_pair[key] = {
                "times": deque(item.get("times") or [], maxlen=config.max_pair_history),
                "bytes_out": deque(item.get("bytes_out") or [], maxlen=config.max_pair_history),
                "packets": deque(item.get("packets") or [], maxlen=config.max_pair_history),
                "first_seen": item.get("first_seen"),
                "last_seen": item.get("last_seen"),
            }
        for item in payload.get("by_source", []):
            features.by_source[item.get("key")] = {
                "records": deque(
                    (dict(record) for record in item.get("records") or []),
                    maxlen=config.max_source_history,
                ),
                "sorted": bool(item.get("sorted", True)),
                "first_seen": item.get("first_seen"),
                "baseline_count": item.get("baseline_count", 0),
                "baseline_mean": item.get("baseline_mean", 0.0),
                "baseline_m2": item.get("baseline_m2", 0.0),
                "last_seen": item.get("last_seen"),
            }
        for item in payload.get("by_dest", []):
            key = tuple(item.get("key") or [])
            features.by_dest[key] = {
                "records": deque(
                    (dict(record) for record in item.get("records") or []),
                    maxlen=config.max_dest_history,
                ),
                "sorted": bool(item.get("sorted", True)),
                "first_seen": item.get("first_seen"),
                "last_seen": item.get("last_seen"),
            }
        for item in payload.get("by_dns", []):
            features.by_dns[item.get("key")] = {
                "records": deque(
                    (dict(record) for record in item.get("records") or []),
                    maxlen=config.max_dns_history,
                ),
                "sorted": bool(item.get("sorted", True)),
                "first_seen": item.get("first_seen"),
                "last_seen": item.get("last_seen"),
            }
        for item in payload.get("tls_fingerprints", []):
            features.tls_fingerprints[item.get("key")] = dict(item.get("entry") or {})
        for item in payload.get("tls_ja3s_fingerprints", []):
            features.tls_ja3s_fingerprints[item.get("key")] = dict(item.get("entry") or {})
        for item in payload.get("tls_client_server_pairs", []):
            key = tuple(item.get("key") or [])
            if len(key) == 2:
                features.tls_client_server_pairs[key] = dict(item.get("entry") or {})
        for item in payload.get("destinations", []):
            key = tuple(item.get("key") or [])
            features.destinations[key] = dict(item.get("entry") or {})
        for pair in payload.get("dns_ngrams", []):
            if isinstance(pair, (list, tuple)) and len(pair) == 2:
                features.dns_ngrams[str(pair[0])] = int(pair[1])
        features.watermark = payload.get("watermark")
        features.total_tls_flows = int(payload.get("total_tls_flows", 0))
        features.evictions = int(payload.get("evictions", 0))
        features.expired_keys = int(payload.get("expired_keys", 0))
        features.history_evictions = int(payload.get("history_evictions", 0))
        features.late_dropped = int(payload.get("late_dropped", 0))
        features.late_accepted = int(payload.get("late_accepted", 0))
        features.ngram_evictions = int(payload.get("ngram_evictions", 0))
        features.last_event_late_dropped = bool(payload.get("last_event_late_dropped", False))
        features.last_event_late_accepted = bool(payload.get("last_event_late_accepted", False))
        return features
