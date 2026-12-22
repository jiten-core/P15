"""Pure-stdlib streaming 5-tuple flow aggregator and pure-ACK classifier.

Groups unidirectional packet metadata by ``(src_ip, dst_ip, src_port, dst_port,
protocol)``, flushes on FIN/RST or configurable idle timeout, and preserves
packet sizes, inter-arrival Δt ms, TCP flags summary, DNS metadata, TLS
JA3/JA4/JA3S/SNI, and QUIC metadata. Never stores payloads or opens sockets.
"""

from __future__ import annotations

from collections import OrderedDict
from datetime import datetime, timezone
from typing import Any, Iterable, Iterator

from .schema import parse_timestamp


def _iso_from_epoch(epoch: float) -> str:
    return (
        datetime.fromtimestamp(epoch, tz=timezone.utc)
        .strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3]
        + "Z"
    )


def _get(event: Any, key: str, default: Any = None) -> Any:
    if hasattr(event, "get"):
        try:
            return event.get(key, default)
        except TypeError:
            pass
    return getattr(event, key, default)


def _parse_flags(raw_flags: Any) -> set[str]:
    if not raw_flags:
        return set()
    if isinstance(raw_flags, (list, tuple, set, frozenset)):
        return {str(f).strip().upper() for f in raw_flags if str(f).strip()}
    text = str(raw_flags).upper()
    tokens: set[str] = set()
    for part in text.replace("|", ",").replace(" ", ",").replace("/", ",").split(","):
        p = part.strip()
        if p:
            tokens.add(p)
    return tokens


def is_pure_ack(event: Any) -> bool:
    """Return True when a TCP packet carries only ACK control metadata (no SYN/FIN/RST/PSH/URG)
    and no DNS/TLS handshake metadata. Used to prevent ACK chatter from inflating
    scan fan-out or C2 beacon periodicity."""
    proto = str(_get(event, "protocol") or "").upper()
    if proto and proto != "TCP":
        return False
    if _get(event, "query_name") or _get(event, "tls_fingerprint") or _get(event, "tls_ja4") or _get(event, "tls_ja3s"):
        return False
    flags = _parse_flags(_get(event, "tcp_flags"))
    if not flags:
        return False
    if "ACK" not in flags:
        return False
    return not bool(flags & {"SYN", "FIN", "RST", "PSH", "URG"})


def _event_epoch(event: Any) -> float:
    ep = _get(event, "epoch")
    if ep is not None:
        try:
            return float(ep)
        except (TypeError, ValueError):
            pass
    ts = _get(event, "timestamp")
    if ts:
        try:
            return parse_timestamp(ts)
        except Exception:
            pass
    return 0.0


def flow_tuple_key(event: Any) -> tuple[Any, Any, Any, Any, str]:
    proto = str(_get(event, "protocol") or "UNKNOWN").upper()
    return (
        _get(event, "src_ip"),
        _get(event, "dst_ip"),
        _get(event, "src_port"),
        _get(event, "dst_port"),
        proto,
    )


def _fmt_host_port(host: Any, port: Any) -> str:
    h = str(host or "?")
    p = str(port) if port is not None else "-"
    if ":" in h and not h.startswith("["):
        return f"[{h}]:{p}"
    return f"{h}:{p}"


def format_flow_key(event: Any) -> str:
    src, dst, sport, dport, proto = flow_tuple_key(event)
    return f"{_fmt_host_port(src, sport)}->{_fmt_host_port(dst, dport)}/{proto}"


class StreamingFlowAggregator:
    """Bounded streaming 5-tuple aggregator for metadata-only flow records."""

    def __init__(
        self,
        *,
        idle_timeout_s: float = 15.0,
        max_flows: int = 4096,
        max_samples: int = 32,
    ) -> None:
        self.idle_timeout_s = max(0.5, float(idle_timeout_s))
        self.max_flows = max(1, int(max_flows))
        self.max_samples = max(4, int(max_samples))
        self._flows: OrderedDict[tuple[Any, Any, Any, Any, str], dict[str, Any]] = OrderedDict()
        self._seq = 0
        self.flushed = 0
        self.evicted = 0

    def add(self, event: Any) -> list[dict[str, Any]]:
        """Ingest one packet/event metadata record and return any flushed flow records."""
        ep = _event_epoch(event)
        emitted: list[dict[str, Any]] = self._flush_idle(ep)
        key = flow_tuple_key(event)
        flags = _parse_flags(_get(event, "tcp_flags"))
        syn_flag = bool(_get(event, "syn")) or ("SYN" in flags and "ACK" not in flags)
        pkt_count = int(_get(event, "packets") or 1)
        b_out = _get(event, "bytes_out")
        b_in = _get(event, "bytes_in")
        b_out_f = float(b_out) if b_out is not None else None
        b_in_f = float(b_in) if b_in is not None else None
        raw_sizes = _get(event, "packet_sizes")

        entry = self._flows.get(key)
        if entry is None:
            self._seq += 1
            entry = {
                "flow_id": str(_get(event, "flow_id") or f"agg-{self._seq:06d}"),
                "flow_key": format_flow_key(event),
                "first_epoch": ep,
                "last_epoch": ep,
                "first_seen": str(_get(event, "timestamp") or _iso_from_epoch(ep)),
                "last_seen": str(_get(event, "timestamp") or _iso_from_epoch(ep)),
                "src_ip": key[0],
                "dst_ip": key[1],
                "src_port": key[2],
                "dst_port": key[3],
                "protocol": key[4],
                "packets": 0,
                "bytes_out": 0.0,
                "bytes_out_seen": False,
                "bytes_in": 0.0,
                "bytes_in_seen": False,
                "flags": set(),
                "syn_count": 0,
                "event_count": 0,
                "packet_sizes": [],
                "interarrival_ms": [],
                "event_type": _get(event, "event_type") or "flow",
                "query_name": _get(event, "query_name"),
                "record_type": _get(event, "record_type"),
                "tls_fingerprint": _get(event, "tls_fingerprint"),
                "tls_ja4": _get(event, "tls_ja4"),
                "tls_ja3s": _get(event, "tls_ja3s"),
                "tls_version": _get(event, "tls_version"),
                "tls_sni": _get(event, "tls_sni"),
                "tls_fingerprint_rare": _get(event, "tls_fingerprint_rare"),
                "direction": _get(event, "direction"),
                "alerts": 0,
                "source_id": _get(event, "source_id"),
            }
            self._flows[key] = entry
        else:
            dt_ms = max(0.0, (ep - entry["last_epoch"]) * 1000.0)
            if len(entry["interarrival_ms"]) < self.max_samples:
                entry["interarrival_ms"].append(round(dt_ms, 3))
            entry["first_epoch"] = min(entry["first_epoch"], ep)
            entry["last_epoch"] = max(entry["last_epoch"], ep)
            ts_str = str(_get(event, "timestamp") or _iso_from_epoch(ep))
            if ep >= entry["last_epoch"]:
                entry["last_seen"] = ts_str
            self._flows.move_to_end(key)

        entry["packets"] += max(1, pkt_count)
        entry["event_count"] += 1
        if b_out_f is not None:
            entry["bytes_out"] += b_out_f
            entry["bytes_out_seen"] = True
        if b_in_f is not None:
            entry["bytes_in"] += b_in_f
            entry["bytes_in_seen"] = True
        if flags:
            entry["flags"].update(flags)
        if syn_flag:
            entry["syn_count"] += 1
        if raw_sizes and isinstance(raw_sizes, list):
            for sz in raw_sizes:
                if len(entry["packet_sizes"]) < self.max_samples:
                    entry["packet_sizes"].append(sz)
        elif b_out_f is not None and len(entry["packet_sizes"]) < self.max_samples:
            entry["packet_sizes"].append(int(round(b_out_f)))
        entry["alerts"] += int(_get(event, "alerts") or 0)

        for field in ("query_name", "record_type", "tls_fingerprint", "tls_ja4", "tls_ja3s", "tls_version", "tls_sni"):
            if not entry.get(field):
                val = _get(event, field)
                if val is not None:
                    entry[field] = val
        if _get(event, "tls_fingerprint_rare") is True:
            entry["tls_fingerprint_rare"] = True
        if entry["event_type"] == "flow" and _get(event, "event_type") in ("dns", "quic", "tls"):
            entry["event_type"] = _get(event, "event_type")

        # Flush immediately on TCP FIN or RST.
        if flags & {"FIN", "RST"}:
            self._flows.pop(key, None)
            self.flushed += 1
            emitted.append(self._finalize(entry))

        while len(self._flows) > self.max_flows:
            _, evicted_entry = self._flows.popitem(last=False)
            self.evicted += 1
            emitted.append(self._finalize(evicted_entry))

        return emitted

    def _flush_idle(self, now_epoch: float) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        cutoff = now_epoch - self.idle_timeout_s
        while self._flows:
            first_key = next(iter(self._flows))
            entry = self._flows[first_key]
            if entry["last_epoch"] <= cutoff:
                self._flows.popitem(last=False)
                self.flushed += 1
                out.append(self._finalize(entry))
            else:
                break
        return out

    def flush_all(self) -> list[dict[str, Any]]:
        """Flush all remaining open flows (e.g., at end of replay or snapshot)."""
        out = [self._finalize(entry) for entry in self._flows.values()]
        self.flushed += len(out)
        self._flows.clear()
        return out

    def snapshot_flows(self) -> list[dict[str, Any]]:
        """Return non-destructive snapshot of currently tracked flows."""
        return [self._finalize(entry) for entry in self._flows.values()]

    @staticmethod
    def _finalize(entry: dict[str, Any]) -> dict[str, Any]:
        duration_ms = round(max(0.0, (entry["last_epoch"] - entry["first_epoch"]) * 1000.0), 3)
        flags_sorted = sorted(entry["flags"])
        ev_cnt = max(1, int(entry["event_count"]))
        syn_ratio = round(entry["syn_count"] / ev_cnt, 4)
        syn_only = ("SYN" in entry["flags"]) and ("ACK" not in entry["flags"])
        dt_mean = (
            round(sum(entry["interarrival_ms"]) / len(entry["interarrival_ms"]), 3)
            if entry["interarrival_ms"]
            else 0.0
        )
        return {
            "timestamp": entry["last_seen"],
            "first_seen": entry["first_seen"],
            "last_seen": entry["last_seen"],
            "epoch": entry["last_epoch"],
            "flow_id": entry["flow_id"],
            "flow_key": entry["flow_key"],
            "src_ip": entry["src_ip"],
            "dst_ip": entry["dst_ip"],
            "src_port": entry["src_port"],
            "dst_port": entry["dst_port"],
            "protocol": entry["protocol"],
            "packets": entry["packets"],
            "bytes_out": round(entry["bytes_out"], 2) if entry["bytes_out_seen"] else None,
            "bytes_in": round(entry["bytes_in"], 2) if entry["bytes_in_seen"] else None,
            "tcp_flags": ",".join(flags_sorted) if flags_sorted else None,
            "syn": syn_only or (entry["syn_count"] > 0 and "ACK" not in entry["flags"]),
            "syn_ratio": syn_ratio,
            "duration_ms": duration_ms,
            "delta_t_ms": dt_mean,
            "packet_sizes": list(entry["packet_sizes"]),
            "interarrival_ms": list(entry["interarrival_ms"]),
            "event_type": entry["event_type"],
            "query_name": entry["query_name"],
            "record_type": entry["record_type"],
            "tls_fingerprint": entry["tls_fingerprint"],
            "tls_ja4": entry["tls_ja4"],
            "tls_ja3s": entry["tls_ja3s"],
            "tls_version": entry["tls_version"],
            "tls_sni": entry["tls_sni"],
            "tls_fingerprint_rare": entry["tls_fingerprint_rare"],
            "direction": entry["direction"],
            "alerts": entry["alerts"],
            "source_id": entry["source_id"],
            "event_count": entry["event_count"],
        }


def aggregate_events_to_flows(
    events: Iterable[Any],
    *,
    idle_timeout_s: float = 15.0,
    max_flows: int = 4096,
) -> list[dict[str, Any]]:
    """Aggregate an ordered sequence of packet/flow metadata records into 5-tuple flows."""
    agg = StreamingFlowAggregator(idle_timeout_s=idle_timeout_s, max_flows=max_flows)
    flows: list[dict[str, Any]] = []
    for ev in events:
        flows.extend(agg.add(ev))
    flows.extend(agg.flush_all())
    return flows


def iter_aggregated_flows(
    events: Iterable[Any],
    *,
    idle_timeout_s: float = 15.0,
    max_flows: int = 4096,
) -> Iterator[dict[str, Any]]:
    """Streaming generator yielding flushed 5-tuple flow records."""
    agg = StreamingFlowAggregator(idle_timeout_s=idle_timeout_s, max_flows=max_flows)
    for ev in events:
        yield from agg.add(ev)
    yield from agg.flush_all()
