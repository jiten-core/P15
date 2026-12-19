from __future__ import annotations
from collections import defaultdict, deque
from math import log2
from typing import Any

class RollingFeatures:
    """Bounded rolling metadata state; never stores packet payloads."""
    def __init__(self, max_events: int = 5000):
        self.events = deque(maxlen=max_events)
        self.by_pair = defaultdict(lambda: deque(maxlen=64))
        self.by_source = defaultdict(lambda: {"hosts": set(), "ports": set()})

    def add(self, event: dict[str, Any]) -> dict[str, Any]:
        self.events.append(event)
        src, dst = event.get("src_ip", "unknown"), event.get("dst_ip", "unknown")
        pair = (src, dst, event.get("dst_port"))
        ts = event.get("epoch", 0.0)
        self.by_pair[pair].append(float(ts))
        self.by_source[src]["hosts"].add(dst)
        if event.get("dst_port") is not None:
            self.by_source[src]["ports"].add(int(event["dst_port"]))
        return self.snapshot(event)

    def snapshot(self, event: dict[str, Any]) -> dict[str, Any]:
        recent = list(self.events)
        sources = [e.get("src_ip", "unknown") for e in recent]
        counts = {s: sources.count(s) for s in set(sources)}
        total = max(1, len(sources))
        source_entropy = -sum((n/total)*log2(n/total) for n in counts.values())
        src = event.get("src_ip", "unknown")
        state = self.by_source[src]
        pair = (src, event.get("dst_ip", "unknown"), event.get("dst_port"))
        times = list(self.by_pair[pair])
        gaps = [b-a for a,b in zip(times, times[1:])]
        mean_gap = sum(gaps)/len(gaps) if gaps else 0.0
        cv = 0.0
        if len(gaps) > 1 and mean_gap:
            variance = sum((x-mean_gap)**2 for x in gaps)/len(gaps)
            cv = (variance**0.5)/mean_gap
        out_b, in_b = float(event.get("bytes_out", 0)), float(event.get("bytes_in", 0))
        dns_name = event.get("query_name", "")
        return {
            "window_event_count": len(recent), "unique_sources": len(counts),
            "source_entropy": round(source_entropy, 4),
            "source_host_fanout": len(state["hosts"]), "source_port_fanout": len(state["ports"]),
            "pair_interarrival_mean_s": round(mean_gap, 4), "pair_interarrival_cv": round(cv, 4),
            "out_in_byte_ratio": round(out_b/max(in_b, 1), 4),
            "dns_query_length": len(dns_name), "dns_query_entropy": round(char_entropy(dns_name), 4),
            "tls_fingerprint": event.get("tls_fingerprint")
        }

def char_entropy(value: str) -> float:
    if not value: return 0.0
    counts = {c: value.count(c) for c in set(value)}
    n = len(value)
    return -sum((v/n)*log2(v/n) for v in counts.values())
