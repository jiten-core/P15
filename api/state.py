"""Thread-safe local replay & telemetry state for DiodeGuard's FastAPI server.

Strictly read-only toward network sources, zero sockets, zero payload storage.
All mutations stay local (source switching restricted to allowlisted repo/var
paths, replay cursor stepping, local triage feedback in var/state/feedback.jsonl,
and audited/reversible allowlist rules in var/state/allowlist.json).
"""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import re
import threading
import time
from typing import Any
from urllib.parse import unquote

from api.live_capture import LiveCaptureStream, find_tshark

from dashboard.logic import (
    ReplayController,
    build_dissection_tree,
    entity_summary,
    filter_alerts,
    format_display_name,
    matches_display_filter,
    parse_alert_epoch,
    rate_series,
    read_real_sensor_status,
    sensor_badge,
    stage_uploaded_capture,
    threat_analysis_cards,
    timeline_points,
    top_destinations,
)
from diodeguard.adapters import create_adapter
from diodeguard.adapters.suricata import load_suricata_alerts
from diodeguard.correlator import correlate_alerts
from diodeguard.exporters import build_mitigation_rule_pack, format_advisory_mitigation
from diodeguard.flow_agg import aggregate_events_to_flows, format_flow_key
from diodeguard.models.bundle import ModelBundle
from diodeguard.models.export import export_feature_records
from diodeguard.models.simulation import score_bundle_records
from diodeguard.policy import (
    AllowlistPolicy,
    alert_feedback_key,
    append_feedback,
    latest_feedback_map,
)
from diodeguard.safety import safety_summary
from diodeguard.schema import MITRE_ATTACK, THREAT_CLASSES

ROOT = Path(__file__).resolve().parents[1]
FORBIDDEN_PAYLOAD_KEYS = frozenset({"payload", "raw_payload", "raw_bytes", "packet_bytes", "hex_dump", "hexdump"})
_SEV_RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}

FILTER_HINTS = [
    "alerts",
    "syn",
    "dns",
    "tls",
    "quic",
    "large",
    "rst",
    "tcp.dstport == 443",
    "udp.dstport == 53",
    "ip.src == ",
    "ip.dst == ",
    "dns.qry.name contains ",
    "tls.ja4 contains ",
    "proto == TCP",
    "proto == UDP",
]


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _strip_payload_fields(obj: Any) -> Any:
    """Defense-in-depth: guarantee zero payload fields ever cross the API."""
    if isinstance(obj, dict):
        return {
            k: _strip_payload_fields(v)
            for k, v in obj.items()
            if str(k).lower() not in FORBIDDEN_PAYLOAD_KEYS
        }
    if isinstance(obj, list):
        return [_strip_payload_fields(item) for item in obj]
    return obj


def _validate_display_filter(expr: str) -> tuple[bool, str | None]:
    q = expr.strip()
    if not q:
        return True, None
    if len(q) > 240:
        return False, "Filter expression too long (max 240 chars)."
    if q.count("(") != q.count(")"):
        return False, "Unbalanced parentheses."
    if q.count('"') % 2 != 0 or q.count("'") % 2 != 0:
        return False, "Unclosed quote literal."
    bad_ops = re.search(r"(===|!==|=>|=<|\|\|\||&&&)", q)
    if bad_ops:
        return False, f"Invalid operator '{bad_ops.group(1)}'."
    # Validate each clause separated by || or && or `or` / `and`
    clauses = re.split(r"\s*(?:\|\||&&)\s*", q)
    known_fields = {
        "ip.src", "ip.dst", "src", "dst", "source", "destination",
        "tcp.dstport", "tcp.srcport", "udp.dstport", "udp.srcport",
        "dstport", "srcport", "dport", "sport", "proto", "protocol",
        "dns.qry.name", "dns", "tls", "tls.ja4", "tls.ja3", "tls.ja3s",
        "tls.sni", "sni", "ja3", "ja4", "ja3s", "bytes", "bytes_out",
        "bytes_in", "packets", "event", "info", "flags", "tcp.flags",
    }
    shorthands = {"all", "alerts", "alert", "syn", "dns", "tls", "quic", "large", "rst", "tcp", "udp", "icmp"}
    for clause in clauses:
        c = clause.strip()
        if not c:
            return False, "Empty clause around logical operator."
        cl = c.lower()
        if cl in shorthands:
            continue
        m_cmp = re.match(r"^([a-zA-Z0-9_.]+)\s*(==|!=|>=|<=|>|<|contains)\s*(.+)$", c, flags=re.IGNORECASE)
        if m_cmp:
            field_name = m_cmp.group(1).lower()
            if field_name not in known_fields:
                return False, f"Unknown field '{m_cmp.group(1)}'. Try ip.src, tcp.dstport, dns.qry.name, tls.ja4."
            continue
        # Plain substring search (e.g. IP address, domain, JA4 prefix) is valid if safe chars.
        if re.fullmatch(r"[a-zA-Z0-9_.:/\- ]+", c):
            continue
        return False, f"Invalid syntax in '{c}'."
    return True, None


def _match_clause(row: dict[str, Any], clause: str) -> bool:
    c = clause.strip()
    if not c:
        return True
    cl = c.lower()
    if cl == "all":
        return True
    if cl in ("alerts", "alert"):
        return int(row.get("alerts") or 0) > 0
    if cl == "quic":
        return (
            str(row.get("event_type") or "").lower() == "quic"
            or "quic" in str(row.get("tls_version") or "").lower()
            or "quic" in str(row.get("protocol") or "").lower()
            or str(row.get("tls_ja4") or "").lower().startswith("q")
        )
    if cl == "tls":
        return bool(row.get("tls_version") or row.get("tls_fingerprint") or row.get("tls_ja4") or row.get("tls_ja3s") or row.get("tls_sni"))
    if cl == "dns":
        return bool(row.get("query_name") or str(row.get("event_type") or "").lower() == "dns" or row.get("dst_port") == 53 or row.get("src_port") == 53)
    if cl == "syn":
        return "syn" in str(row.get("tcp_flags") or "").lower() or row.get("syn") is True
    if cl == "rst":
        return "rst" in str(row.get("tcp_flags") or "").lower() or "failed" in str(row.get("connection_outcome") or "").lower()
    if cl == "large":
        return float(row.get("bytes_out") or 0) + float(row.get("bytes_in") or 0) >= 10_000
    if cl in ("tcp", "udp", "icmp"):
        return str(row.get("protocol") or "").lower() == cl

    m_cmp = re.match(r"^([a-zA-Z0-9_.]+)\s*(==|!=|>=|<=|>|<|contains)\s*(.+)$", c, flags=re.IGNORECASE)
    if m_cmp:
        field_name = m_cmp.group(1).lower()
        op = m_cmp.group(2).lower()
        raw_val = m_cmp.group(3).strip().strip('"').strip("'")
        val_low = raw_val.lower()
        field_val: Any
        if field_name in ("ip.src", "src", "source"):
            field_val = row.get("src_ip")
        elif field_name in ("ip.dst", "dst", "destination"):
            field_val = row.get("dst_ip")
        elif field_name in ("tcp.dstport", "udp.dstport", "dstport", "dport"):
            field_val = row.get("dst_port")
        elif field_name in ("tcp.srcport", "udp.srcport", "srcport", "sport"):
            field_val = row.get("src_port")
        elif field_name in ("proto", "protocol"):
            field_val = row.get("protocol")
        elif field_name in ("dns.qry.name", "dns"):
            field_val = row.get("query_name")
        elif field_name in ("tls.ja4", "ja4"):
            field_val = row.get("tls_ja4")
        elif field_name in ("tls.ja3", "ja3"):
            field_val = row.get("tls_fingerprint")
        elif field_name in ("tls.ja3s", "ja3s"):
            field_val = row.get("tls_ja3s")
        elif field_name in ("tls.sni", "sni"):
            field_val = row.get("tls_sni")
        elif field_name == "tls":
            field_val = row.get("tls_version")
        elif field_name == "bytes":
            field_val = float(row.get("bytes_out") or 0) + float(row.get("bytes_in") or 0)
        elif field_name in ("bytes_out", "bytes_in", "packets"):
            field_val = row.get(field_name)
        elif field_name in ("flags", "tcp.flags"):
            field_val = row.get("tcp_flags")
        elif field_name == "event":
            field_val = row.get("event_type")
        else:
            field_val = row.get(field_name)

        if op == "contains":
            return field_val is not None and val_low in str(field_val).lower()
        if op in (">", ">=", "<", "<="):
            try:
                lhs = float(field_val)
                rhs = float(raw_val)
                if op == ">":
                    return lhs > rhs
                if op == ">=":
                    return lhs >= rhs
                if op == "<":
                    return lhs < rhs
                return lhs <= rhs
            except (TypeError, ValueError):
                return False
        eq = field_val is not None and str(field_val).lower() == val_low
        return eq if op == "==" else not eq

    # Fallback: legacy matches_display_filter + broad text check.
    display_row = {
        "Time": row.get("timestamp"),
        "Source": row.get("src_ip"),
        "Destination": row.get("dst_ip"),
        "Sport": row.get("src_port"),
        "Dport": row.get("dst_port"),
        "Proto": row.get("protocol") or "",
        "Protocol": row.get("protocol") or "",
        "Event": row.get("event_type") or "",
        "DNS Query": row.get("query_name") or "",
        "TLS": row.get("tls_version") or "",
        "JA3": row.get("tls_fingerprint") or "",
        "JA4": row.get("tls_ja4") or "",
        "Info": f"{row.get('event_type') or ''} {row.get('tls_version') or ''} {row.get('query_name') or ''} {row.get('tls_ja4') or ''} {row.get('tls_sni') or ''}".strip(),
    }
    return matches_display_filter(display_row, c)


def _match_filter_expr(row: dict[str, Any], expr: str) -> bool:
    q = expr.strip()
    if not q:
        return True
    or_groups = re.split(r"\s*\|\|\s*", q)
    for grp in or_groups:
        and_clauses = re.split(r"\s*&&\s*", grp)
        if all(_match_clause(row, cl) for cl in and_clauses):
            return True
    return False


def _shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    total = float(len(text))
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 4)


def _sample_points(points: list[dict[str, Any]], max_points: int = 60) -> list[dict[str, Any]]:
    if len(points) <= max_points:
        return points
    stride = len(points) / float(max_points)
    return [points[min(len(points) - 1, int(i * stride))] for i in range(max_points)]


def _build_traffic_analytics(history: list[dict[str, Any]], *, max_points: int = 60) -> dict[str, Any]:
    """Metadata-only trend series computed from the bounded local capture history.

    Missing directional/query values stay ``None`` — never silently coerced to zero.
    """
    epochs: list[float] = []
    for row in history:
        ep = row.get("epoch")
        if ep is None:
            ep = parse_alert_epoch(row.get("timestamp"))
        if ep is not None:
            epochs.append(float(ep))
    span_seconds = round(max(epochs) - min(epochs), 3) if len(epochs) >= 2 else 0.0
    bucket_s = max(1.0, round(span_seconds / 40.0, 2)) if span_seconds > 0 else 5.0

    buckets: dict[float, dict[str, Any]] = {}
    for row in history:
        ep = row.get("epoch")
        if ep is None:
            ep = parse_alert_epoch(row.get("timestamp"))
        if ep is None:
            continue
        b = float(int(float(ep) // bucket_s) * bucket_s)
        entry = buckets.setdefault(b, {"events": 0, "bytes_out": None, "bytes_in": None})
        entry["events"] += 1
        bo = row.get("bytes_out")
        if bo is not None:
            entry["bytes_out"] = float(bo) if entry["bytes_out"] is None else entry["bytes_out"] + float(bo)
        bi = row.get("bytes_in")
        if bi is not None:
            entry["bytes_in"] = float(bi) if entry["bytes_in"] is None else entry["bytes_in"] + float(bi)
    rate_points = []
    for b in sorted(buckets):
        e = buckets[b]
        rate_points.append({
            "timestamp": datetime.fromtimestamp(b, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "epoch": b,
            "events": e["events"],
            "events_per_second": round(e["events"] / bucket_s, 4),
            "bytes_out": round(e["bytes_out"], 2) if e["bytes_out"] is not None else None,
            "bytes_in": round(e["bytes_in"], 2) if e["bytes_in"] is not None else None,
        })
    rate_trend = _sample_points(rate_points, max_points)

    dns_all: list[dict[str, Any]] = []
    for row in history:
        qn = row.get("query_name")
        length = row.get("dns_query_length")
        entropy = row.get("dns_query_entropy")
        if length is None and isinstance(qn, str) and qn:
            length = len(qn)
        if entropy is None and isinstance(qn, str) and qn:
            entropy = _shannon_entropy(qn)
        if length is None:
            continue
        dns_all.append({
            "timestamp": row.get("timestamp"),
            "flow_id": row.get("flow_id"),
            "query_length": float(length),
            "query_entropy": float(entropy) if entropy is not None else None,
        })
    dns_trend = _sample_points(dns_all, max_points)

    fanout_all: list[dict[str, Any]] = []
    seen_hosts: dict[str, set[str]] = {}
    seen_ports: dict[str, set[Any]] = {}
    max_hosts = 0
    max_ports = 0
    for row in history:
        src = row.get("src_ip")
        if not src:
            continue
        hosts = seen_hosts.setdefault(src, set())
        ports = seen_ports.setdefault(src, set())
        dst = row.get("dst_ip")
        if dst:
            hosts.add(str(dst))
        dport = row.get("dst_port")
        if dport is not None:
            ports.add(dport)
        hcount = len(hosts)
        pcount = len(ports)
        max_hosts = max(max_hosts, hcount)
        max_ports = max(max_ports, pcount)
        fanout_all.append({
            "timestamp": row.get("timestamp"),
            "src_ip": src,
            "unique_hosts": hcount,
            "unique_ports": pcount,
        })
    fanout = _sample_points(fanout_all, max_points)

    beacon_all: list[dict[str, Any]] = []
    pair_state: dict[tuple[str, str], dict[str, float]] = {}
    for row in history:
        src = row.get("src_ip")
        dst = row.get("dst_ip")
        if not src or not dst:
            continue
        ep = row.get("epoch")
        if ep is None:
            ep = parse_alert_epoch(row.get("timestamp"))
        if ep is None:
            continue
        key = (str(src), str(dst))
        st = pair_state.get(key)
        if st is None:
            pair_state[key] = {"last": float(ep), "n": 0.0, "mean": 0.0, "m2": 0.0}
            continue
        gap = float(ep) - st["last"]
        st["last"] = float(ep)
        if gap <= 0:
            continue
        st["n"] += 1.0
        delta = gap - st["mean"]
        st["mean"] += delta / st["n"]
        st["m2"] += delta * (gap - st["mean"])
        n = int(st["n"])
        if n >= 2 and st["mean"] > 0:
            variance = st["m2"] / float(n - 1)
            cv = math.sqrt(max(variance, 0.0)) / st["mean"]
            beacon_all.append({
                "timestamp": row.get("timestamp"),
                "pair": f"{src}->{dst}",
                "interarrival_mean_s": round(st["mean"], 3),
                "interarrival_cv": round(cv, 3),
            })
    beacon_intervals = _sample_points(beacon_all, max_points)

    return {
        "note": "Computed from bounded local capture history; metadata only, no payload values.",
        "max_points": max_points,
        "span_seconds": span_seconds,
        "bucket_seconds": bucket_s,
        "rate_trend": rate_trend,
        "dns_trend": dns_trend,
        "dns_stats": {
            "events": len(dns_all),
            "max_query_length": max((p["query_length"] for p in dns_all), default=None),
            "max_query_entropy": max(
                (p["query_entropy"] for p in dns_all if p["query_entropy"] is not None), default=None
            ),
        },
        "fanout": fanout,
        "fanout_stats": {"max_unique_hosts": max_hosts, "max_unique_ports": max_ports},
        "beacon_intervals": beacon_intervals,
    }


def _row_tag(row: dict[str, Any]) -> str:
    if int(row.get("alerts") or 0) > 0:
        return "alert"
    if row.get("tls_fingerprint_rare") is True:
        return "rare"
    if (
        str(row.get("event_type") or "").lower() == "quic"
        or "quic" in str(row.get("tls_version") or "").lower()
        or str(row.get("tls_ja4") or "").lower().startswith("q")
    ):
        return "quic"
    if row.get("tls_version") or row.get("tls_fingerprint") or row.get("tls_ja4") or row.get("tls_ja3s"):
        return "tls"
    if row.get("query_name") or str(row.get("event_type") or "").lower() == "dns":
        return "dns"
    if "syn" in str(row.get("tcp_flags") or "").lower() or row.get("syn") is True:
        return "syn"
    return "plain"


def _row_info(row: dict[str, Any]) -> str:
    if row.get("query_name"):
        rt = f"{row.get('record_type')} " if row.get("record_type") else ""
        return f"{rt}{row['query_name']}".strip()
    if row.get("tls_ja4"):
        sni = f" SNI={row['tls_sni']}" if row.get("tls_sni") else ""
        return f"{row.get('tls_version') or 'TLS'}{sni} JA4={str(row['tls_ja4'])[:16]}…"
    if row.get("tls_sni"):
        return f"{row.get('tls_version') or 'TLS'} SNI={row['tls_sni']}"
    if row.get("tls_version"):
        return str(row["tls_version"])
    if row.get("tcp_flags"):
        return f"[{row['tcp_flags']}]"
    if int(row.get("alerts") or 0) > 0:
        return "metadata alert"
    return f"{row.get('protocol') or 'IP'} flow metadata"


def discover_sources() -> list[dict[str, Any]]:
    """Return real local passive sources available in the repo/var allowlist."""
    sources: list[dict[str, Any]] = []
    if find_tshark():
        sources.append({
            "id": "live_network",
            "label": "Live Network",
            "mode": "LIVE NETWORK",
            "path": "tshark://auto-up",
            "size_bytes": 0,
            "filename": "live-stream",
        })
    spool_dir = ROOT / "var" / "spool"
    spool_files = sorted(
        (p for p in spool_dir.glob("*.pcap*") if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    ) if spool_dir.is_dir() else []
    if spool_files:
        latest = spool_files[0]
        sources.append({
            "id": "live_spool",
            "label": "Live Spool",
            "mode": "LIVE SPOOL",
            "path": str(latest),
            "size_bytes": latest.stat().st_size,
            "filename": latest.name,
        })
    candidates = [
        ("heavy_corpus", "Heavy Lab Corpus", "LAB CORPUS", ROOT / "var" / "corpus" / "heavy_labeled.pcap"),
        ("mawi_backbone", "MAWI Backbone", "LAB CORPUS", ROOT / "var" / "datasets" / "mawi_2025_slice.pcap"),
        ("wire_demo", "Wire Demo", "REPLAY", ROOT / "data" / "wire_demo.pcap"),
        ("demo_fixture", "Demo Fixture", "REPLAY", ROOT / "data" / "demo_flows.jsonl"),
    ]
    for sid, label, mode, path in candidates:
        if path.is_file():
            sources.append({
                "id": sid,
                "label": label,
                "mode": mode,
                "path": str(path),
                "size_bytes": path.stat().st_size,
                "filename": path.name,
            })
    return sources


def _pick_initial_source() -> dict[str, Any]:
    """Prefer real live_spool when present; otherwise return honest idle empty state."""
    sources = discover_sources()
    for s in sources:
        if s["id"] == "live_spool":
            return s
    return {
        "id": "none",
        "label": "No Source Loaded",
        "mode": "IDLE",
        "path": "",
        "size_bytes": 0,
        "filename": "",
    }


def _default_profile_for_source(source_id: str) -> str:
    if source_id == "mawi_backbone":
        return "public_high_noise"
    if source_id in ("live_network", "live_spool", "upload"):
        return "balanced_live"
    return "standard"


PUBLIC_WIFI_PRESET_RULES: list[dict[str, str]] = [
    {"kind": "cidr", "value": "224.0.0.0/4", "note": "IPv4 multicast (mDNS/SSDP/IGMP)"},
    {"kind": "cidr", "value": "239.255.255.250/32", "note": "SSDP discovery"},
    {"kind": "cidr", "value": "255.255.255.255/32", "note": "IPv4 limited broadcast"},
    {"kind": "cidr", "value": "ff02::/16", "note": "IPv6 link-local multicast"},
    {"kind": "port", "value": "5353", "note": "mDNS discovery"},
    {"kind": "port", "value": "1900", "note": "SSDP / UPnP"},
    {"kind": "port", "value": "5355", "note": "LLMNR"},
    {"kind": "port", "value": "67", "note": "DHCP server"},
    {"kind": "port", "value": "68", "note": "DHCP client"},
    {"kind": "port", "value": "123", "note": "NTP time sync"},
    {"kind": "domain", "value": "googlevideo.com", "note": "Google/YouTube video CDN"},
    {"kind": "domain", "value": "akamaiedge.net", "note": "Akamai CDN"},
    {"kind": "domain", "value": "cloudfront.net", "note": "AWS CloudFront CDN"},
    {"kind": "domain", "value": "cdn-apple.com", "note": "Apple OS/CDN"},
    {"kind": "domain", "value": "windowsupdate.com", "note": "Windows Update"},
    {"kind": "domain", "value": "gstatic.com", "note": "Google static CDN"},
]


def _incident_risk_score(inc: dict[str, Any]) -> float:
    sev_w = {"critical": 4.0, "high": 3.0, "medium": 2.0, "low": 1.0}.get(
        str(inc.get("highest_severity") or inc.get("severity") or "low").lower(), 1.0
    )
    agreement = max(1, int(inc.get("tool_agreement_count") or 1))
    ev = inc.get("evidence_features") if isinstance(inc.get("evidence_features"), dict) else {}
    intel_mult = 1.35 if ev.get("tls_ja3_intel_hit") or ev.get("triggered_rule") == "known_bad_ja3" else 1.0
    repeat_cnt = max(1, int(inc.get("repeat_count") or 1))
    repeat_mult = 1.0 + min(0.5, 0.1 * (repeat_cnt - 1))
    return round(sev_w * (1.0 + 0.5 * (agreement - 1)) * intel_mult * repeat_mult, 2)


def _why_and_next_step(alert: dict[str, Any]) -> tuple[str, str, str]:
    ev = alert.get("evidence_features") if isinstance(alert.get("evidence_features"), dict) else {}
    triggered = str(ev.get("triggered_rule") or alert.get("detector_id") or "heuristic")
    why_ev = ev.get("why_it_fired")
    next_ev = ev.get("suggested_next_step")
    if isinstance(why_ev, str) and why_ev and isinstance(next_ev, str) and next_ev:
        return triggered, why_ev, next_ev
    tc = str(alert.get("threat_class") or "")
    src = alert.get("src_ip") or "source"
    dst = alert.get("dst_ip") or "destination"
    if tc == "ddos":
        return (
            triggered,
            f"Burst of {ev.get('flows_per_sec', '?')} ev/s ({ev.get('unique_sources', '?')} sources, SYN {ev.get('syn_ratio', 0)}) toward {dst}.",
            "Check edge rate limits or mute if benign CDN/burst.",
        )
    if tc == "c2_beaconing":
        return (
            triggered,
            f"Regular {ev.get('pair_interarrival_mean_s', '?')}s interval (CV {ev.get('pair_interarrival_cv', '?')}) between {src} and {dst}.",
            "Verify process/app or Follow Flow to confirm periodicity.",
        )
    if tc == "dga_dns_tunnelling":
        return (
            triggered,
            f"Unusual DNS query metadata from {src} (entropy {ev.get('dns_query_entropy', '?')}, len {ev.get('dns_query_length', '?')}).",
            "Review domain/TXT rate or mute internal service.",
        )
    if tc == "encrypted_session_anomaly":
        return (
            triggered,
            f"Rare or correlated TLS/QUIC metadata from {src} (no payload decrypted).",
            "Check JA3/JA4/JA3S reputation and SNI.",
        )
    if tc == "reconnaissance":
        return (
            triggered,
            f"{src} fanned out across {ev.get('source_host_fanout', '?')} hosts / {ev.get('source_port_fanout', '?')} ports.",
            "Verify if authorized scanner; otherwise export offline block rule.",
        )
    if tc == "data_exfiltration":
        raw_ratio = ev.get("out_in_byte_ratio")
        ratio_txt = f"{float(raw_ratio):.1f}×" if isinstance(raw_ratio, (int, float)) else str(raw_ratio or "?")
        return (
            triggered,
            f"High outbound/inbound byte ratio ({ratio_txt}) from {src} to {dst}.",
            "Inspect destination and Follow Flow volume.",
        )
    return triggered, str(alert.get("explanation") or "Passive metadata anomaly."), "Inspect evidence and Follow Flow."


def _short_class(cls: str) -> str:
    return {
        "encrypted_session_anomaly": "tls_anom",
        "dga_dns_tunnelling": "dga_dns",
        "data_exfiltration": "exfil",
        "reconnaissance": "recon",
        "c2_beaconing": "c2_beacon",
        "ddos": "ddos",
    }.get(cls, cls)


def _norm_triage(label: str | None) -> str:
    raw = str(label or "open").strip().lower()
    if raw == "ack":
        return "acknowledged"
    return raw


class DiodeGuardAPIState:
    """Single in-process read-only state manager behind api/server.py."""

    def __init__(self) -> None:
        self.lock = threading.RLock()
        self.feedback_path = ROOT / "var" / "state" / "feedback.jsonl"
        self.allowlist_path = ROOT / "var" / "state" / "allowlist.json"
        self.legacy_allowlist_path = ROOT / "var" / "allowlist.json"
        self.suricata_eve_path = ROOT / "var" / "corpus" / "heavy_suricata_eve.json"
        self.bundle_dir = ROOT / "models_bundle"
        for local_dir in (ROOT / "var" / "state", ROOT / "var" / "uploads", ROOT / "var" / "exports", ROOT / "var" / "spool"):
            local_dir.mkdir(parents=True, exist_ok=True)
        self.running = False
        self.tick_events = 8
        self.tick_interval_s = 0.45
        self.live = LiveCaptureStream()
        src = _pick_initial_source()
        self.active_source = src
        profile = _default_profile_for_source(src["id"])
        self.detection_profile = profile
        self.controller = ReplayController(
            src["path"] or str(ROOT / "data" / "demo_flows.jsonl"),
            source_id=src["id"],
            input_format="auto",
            max_events=5000,
        )
        self.controller.pipeline.config.detection_profile = profile
        self.controller.pipeline.config.sensitivity_profile = profile
        # Start with a warm slice processed only when a real source was selected.
        if src["id"] != "none" and not self.controller.fixture_error and self.controller.total_events > 0:
            self.controller.step(self.controller.total_events)
        self._ml_cache: dict[str, Any] | None = None
        self._last_ml_sig: tuple[Any, ...] | None = None
        # Auto-start real-time live network streaming outside unit tests.
        import sys as _sys
        in_pytest = bool(os.environ.get("PYTEST_CURRENT_TEST")) or ("pytest" in _sys.modules)
        if not in_pytest and os.environ.get("DIODEGUARD_AUTO_LIVE", "1") == "1":
            if self.live.start():
                self.active_source = {
                    "id": "live_network",
                    "label": "Live Network",
                    "mode": "LIVE NETWORK",
                    "path": f"tshark://iface-{self.live.interface_id}",
                    "size_bytes": 0,
                    "filename": self.live.interface_name or "live-stream",
                }

    def _is_live(self) -> bool:
        return self.active_source.get("id") == "live_network"

    # ------------------------------------------------------------ allowlist CRUD
    def _read_allowlist_doc(self) -> dict[str, Any]:
        target = self.allowlist_path if self.allowlist_path.is_file() else self.legacy_allowlist_path
        if target.is_file():
            try:
                data = json.loads(target.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    data.setdefault("rules", [])
                    data.setdefault("cidrs", [])
                    data.setdefault("domains", [])
                    data.setdefault("ports", [])
                    data.setdefault("ja4s", [])
                    data.setdefault("threat_classes", [])
                    return data
            except (OSError, json.JSONDecodeError):
                pass
        return {"rules": [], "cidrs": [], "domains": [], "ports": [], "ja4s": [], "threat_classes": []}

    def _write_allowlist_doc(self, doc: dict[str, Any]) -> None:
        # Synchronize flat arrays for backward compatibility with AllowlistPolicy.load().
        rules = doc.get("rules") or []
        cidrs: list[str] = []
        domains: list[str] = []
        ports: list[int] = []
        ja4s: list[str] = []
        for r in rules:
            kind = str(r.get("kind") or "").lower()
            val = r.get("value")
            if kind == "cidr" and val and str(val) not in cidrs:
                cidrs.append(str(val))
            elif kind == "domain" and val and str(val).lower() not in domains:
                domains.append(str(val).lower())
            elif kind == "port" and str(val).isdigit() and int(val) not in ports:
                ports.append(int(val))
            elif kind == "ja4" and val and str(val) not in ja4s:
                ja4s.append(str(val))
        doc["cidrs"] = cidrs
        doc["domains"] = domains
        doc["ports"] = ports
        doc["ja4s"] = ja4s
        self.allowlist_path.parent.mkdir(parents=True, exist_ok=True)
        self.allowlist_path.write_text(json.dumps(doc, indent=2, sort_keys=True), encoding="utf-8")

    def _load_policy(self) -> AllowlistPolicy:
        doc = self._read_allowlist_doc()
        return AllowlistPolicy.from_dict(doc)

    def _match_audited_rule(self, alert: dict[str, Any], rules: list[dict[str, Any]]) -> tuple[bool, str | None, str | None]:
        """Match against audited allowlist rules (supporting optional threat_class scoping)."""
        ev = alert.get("evidence_features") if isinstance(alert.get("evidence_features"), dict) else {}
        tclass = str(alert.get("threat_class") or "")
        for r in rules:
            r_tc = r.get("threat_class")
            if r_tc and str(r_tc) != tclass:
                continue
            kind = str(r.get("kind") or "").lower()
            val = str(r.get("value") or "").strip()
            if not val:
                continue
            if kind == "cidr":
                pol = AllowlistPolicy(cidrs=(val,))
                hit, _ = pol.match_alert(alert)
                if hit:
                    return True, f"allowlist:{r['id']} (cidr={val})", str(r["id"])
            elif kind == "domain":
                pol = AllowlistPolicy(domains=(val,))
                hit, _ = pol.match_alert(alert)
                if hit:
                    return True, f"allowlist:{r['id']} (domain={val})", str(r["id"])
            elif kind == "port" and val.isdigit():
                p_int = int(val)
                if alert.get("dst_port") == p_int or alert.get("src_port") == p_int or ev.get("dst_port") == p_int:
                    return True, f"allowlist:{r['id']} (port={p_int})", str(r["id"])
            elif kind == "ja4":
                ja4 = alert.get("tls_ja4") or ev.get("tls_ja4") or alert.get("tls_fingerprint") or ev.get("tls_fingerprint")
                if ja4 and str(ja4) == val:
                    return True, f"allowlist:{r['id']} (ja4={val})", str(r["id"])
        return False, None, None

    def get_allowlist(self) -> dict[str, Any]:
        with self.lock:
            doc = self._read_allowlist_doc()
            rules = list(doc.get("rules") or [])
            preset_active = any(r.get("preset") == "public_wifi" for r in rules)
            return {
                "path": str(self.allowlist_path),
                "rules": rules,
                "count": len(rules),
                "public_wifi_preset_enabled": preset_active,
                "network_action_taken": False,
            }

    def toggle_public_wifi_preset(self, enabled: bool) -> dict[str, Any]:
        """Add or remove the audited Public Wi-Fi infrastructure allowlist preset."""
        with self.lock:
            doc = self._read_allowlist_doc()
            rules: list[dict[str, Any]] = [
                r for r in (doc.get("rules") or []) if r.get("preset") != "public_wifi"
            ]
            if enabled:
                existing_ids = {str(r.get("id")) for r in rules}
                now = _utc_now()
                for spec in PUBLIC_WIFI_PRESET_RULES:
                    k, v = spec["kind"], spec["value"]
                    sig = f"preset:public_wifi:{k}:{v}"
                    rid = "pw-" + hashlib.sha256(sig.encode("utf-8")).hexdigest()[:10]
                    if rid in existing_ids:
                        continue
                    rules.append({
                        "id": rid,
                        "kind": k,
                        "value": v,
                        "threat_class": None,
                        "preset": "public_wifi",
                        "note": spec["note"],
                        "created_at": now,
                    })
            doc["rules"] = rules
            self._write_allowlist_doc(doc)
            return {
                "ok": True,
                "public_wifi_preset_enabled": bool(enabled),
                "count": len(rules),
                "network_action_taken": False,
            }

    def set_detection_profile(self, profile: str) -> dict[str, Any]:
        """Switch detection profile and immediately re-evaluate the active source."""
        prof = str(profile or "").strip().lower()
        if prof not in ("standard", "balanced_live", "public_high_noise"):
            raise ValueError(f"Unsupported detection profile: {profile!r}")
        with self.lock:
            self.detection_profile = prof
            if self._is_live():
                self.live.set_profile(prof)
            elif self.active_source.get("id") != "none":
                self.controller.reset()
                self.controller.pipeline.config.detection_profile = prof
                self.controller.pipeline.config.sensitivity_profile = prof
                if not self.controller.fixture_error and self.controller.total_events > 0:
                    self.controller.step(self.controller.total_events)
            self._ml_cache = None
            return {"ok": True, "detection_profile": prof}

    def mute_pattern(
        self,
        *,
        kind: str,
        value: str,
        threat_class: str | None = None,
        note: str = "",
    ) -> dict[str, Any]:
        with self.lock:
            k = kind.strip().lower()
            if k not in ("cidr", "domain", "port", "ja4"):
                raise ValueError(f"Unsupported allowlist kind: {kind!r}")
            v = value.strip()
            if not v:
                raise ValueError("Allowlist value cannot be empty.")
            if k == "cidr" and "/" not in v:
                v = f"{v}/128" if ":" in v else f"{v}/32"
            if k == "port" and not v.isdigit():
                raise ValueError("Port allowlist value must be numeric.")
            doc = self._read_allowlist_doc()
            rules: list[dict[str, Any]] = list(doc.get("rules") or [])
            sig = f"{k}:{v}:{threat_class or '*'}"
            rule_id = "al-" + hashlib.sha256(sig.encode("utf-8")).hexdigest()[:10]
            existing = next((r for r in rules if r.get("id") == rule_id), None)
            if existing is None:
                entry = {
                    "id": rule_id,
                    "kind": k,
                    "value": v,
                    "threat_class": threat_class or None,
                    "note": note.strip() or f"Muted via SOC ({k}={v})",
                    "created_at": _utc_now(),
                }
                rules.append(entry)
                doc["rules"] = rules
                self._write_allowlist_doc(doc)
            else:
                entry = existing
            return {
                "ok": True,
                "rule": entry,
                "count": len(rules),
                "network_action_taken": False,
            }

    def delete_allowlist_rule(self, rule_id: str) -> dict[str, Any]:
        with self.lock:
            doc = self._read_allowlist_doc()
            rules = list(doc.get("rules") or [])
            new_rules = [r for r in rules if str(r.get("id")) != rule_id]
            if len(new_rules) == len(rules):
                raise ValueError(f"Allowlist rule not found: {rule_id!r}")
            doc["rules"] = new_rules
            self._write_allowlist_doc(doc)
            return {
                "ok": True,
                "deleted_id": rule_id,
                "count": len(new_rules),
                "network_action_taken": False,
            }

    # ------------------------------------------------------------ source / replay
    def _is_path_allowed(self, target: Path) -> bool:
        resolved = target.resolve()
        allowed_roots = [
            (ROOT / "data").resolve(),
            (ROOT / "var" / "spool").resolve(),
            (ROOT / "var" / "corpus").resolve(),
            (ROOT / "var" / "datasets").resolve(),
            (ROOT / "var" / "uploads").resolve(),
        ]
        import tempfile
        allowed_roots.append(Path(tempfile.gettempdir()).resolve())
        for base in allowed_roots:
            try:
                resolved.relative_to(base)
                return True
            except ValueError:
                continue
        return False

    def select_source(self, source_id: str, custom_path: str | None = None) -> dict[str, Any]:
        with self.lock:
            if source_id == "live_network":
                started = self.live.start()
                self.running = False
                self.active_source = {
                    "id": "live_network",
                    "label": "Live Network",
                    "mode": "LIVE NETWORK",
                    "path": f"tshark://iface-{self.live.interface_id or 'none'}",
                    "size_bytes": 0,
                    "filename": self.live.interface_name or "live-stream",
                }
                if not started and self.live.error:
                    raise ValueError(self.live.error)
                self._ml_cache = None
                return self.active_source
            if self.live.running:
                self.live.stop()
            chosen: dict[str, Any] | None = None
            if source_id == "upload" and custom_path:
                p = Path(custom_path).expanduser()
                if not p.is_file() or not self._is_path_allowed(p):
                    raise ValueError("Uploaded/custom capture path is missing or outside allowed local directories.")
                chosen = {
                    "id": "upload",
                    "label": "Uploaded PCAP",
                    "mode": "REPLAY",
                    "path": str(p),
                    "size_bytes": p.stat().st_size,
                    "filename": p.name,
                }
            else:
                for src in discover_sources():
                    if src["id"] == source_id:
                        chosen = src
                        break
            if chosen is None:
                raise ValueError(f"Unknown local source: {source_id!r}")
            self.running = False
            self.active_source = chosen
            prof = _default_profile_for_source(chosen["id"])
            self.detection_profile = prof
            self.controller = ReplayController(
                chosen["path"],
                source_id=chosen["id"],
                input_format="auto",
                max_events=5000,
            )
            self.controller.pipeline.config.detection_profile = prof
            self.controller.pipeline.config.sensitivity_profile = prof
            if not self.controller.fixture_error and self.controller.total_events > 0:
                self.controller.step(self.controller.total_events)
            self._ml_cache = None
            self._last_ml_sig = None
            return chosen

    def stage_upload(self, content: bytes, filename: str) -> dict[str, Any]:
        uploads_dir = ROOT / "var" / "uploads"
        uploads_dir.mkdir(parents=True, exist_ok=True)
        info = stage_uploaded_capture(content, filename, staging_dir=uploads_dir)
        return self.select_source("upload", custom_path=info["path"])

    def replay_control(self, action: str, *, step_size: int = 8) -> dict[str, Any]:
        with self.lock:
            act = action.strip().lower()
            if self._is_live():
                if act == "play":
                    self.live.start()
                elif act == "pause":
                    self.live.stop()
                elif act == "reset":
                    self.live.reset()
                elif act == "load_latest_spool":
                    self.select_source("live_spool")
                return {
                    "action": act,
                    "running": self.live.running,
                    "index": self.live.total_packets,
                    "total_events": self.live.total_packets,
                    "finished": False,
                    "alerts": len(self.live.alerts),
                    "tick_events": self.tick_events,
                }
            if act == "load_latest_spool":
                self.select_source("live_spool")
            elif act == "play":
                if self.controller.finished:
                    self.controller.reset()
                self.running = True
            elif act == "pause":
                self.running = False
            elif act == "reset":
                self.running = False
                self.controller.reset()
                self._ml_cache = None
            elif act == "set_speed":
                self.tick_events = max(1, min(int(step_size), 500))
            elif act == "step":
                self.running = False
                self.controller.step(max(1, min(int(step_size), 500)))
            elif act == "finish":
                self.running = False
                remaining = max(0, self.controller.total_events - self.controller.index)
                if remaining:
                    self.controller.step(remaining)
            else:
                raise ValueError(f"Unsupported replay action: {action!r}")
            return {
                "action": act,
                "running": self.running,
                "index": self.controller.index,
                "total_events": self.controller.total_events,
                "finished": self.controller.finished,
                "alerts": len(self.controller.alerts),
                "tick_events": self.tick_events,
            }

    def tick_if_running(self) -> bool:
        with self.lock:
            if not self.running or self.controller.finished or self.controller.fixture_error:
                self.running = False
                return False
            self.controller.step(self.tick_events)
            if self.controller.finished:
                self.running = False
            return True

    # ------------------------------------------------------------ alerts & incidents
    def _enriched_alerts(self, *, correlate_suricata: bool = True) -> list[dict[str, Any]]:
        if self._is_live():
            raw = [dict(a) for a in self.live.alerts]
            history_src = list(self.live.history)
        else:
            raw = [dict(a) for a in self.controller.alerts]
            history_src = list(self.controller.history)
        if correlate_suricata and raw and self.suricata_eve_path.is_file() and self.active_source["id"] == "heavy_corpus":
            try:
                raw = correlate_alerts(raw, load_suricata_alerts(self.suricata_eve_path), window_seconds=60.0)
            except Exception:
                pass
        doc = self._read_allowlist_doc()
        rules = list(doc.get("rules") or [])
        policy = AllowlistPolicy.from_dict(doc)
        tagged = policy.apply_to_alerts(raw)
        fb_map = latest_feedback_map(self.feedback_path)
        history_by_flow = {str(r.get("flow_id") or ""): r for r in history_src}

        out: list[dict[str, Any]] = []
        for idx, a in enumerate(tagged):
            key = alert_feedback_key(a)
            tclass = str(a.get("threat_class") or "")
            src_s = str(a.get("src_ip") or "?")
            dst_s = str(a.get("dst_ip") or "?")
            inc_fb_key = f"incident|{tclass}|{src_s}|{dst_s}"
            fb = fb_map.get(inc_fb_key) or fb_map.get(key)
            fid = str(a.get("flow_id") or "")
            h = history_by_flow.get(fid, {})
            ev = a.get("evidence_features") if isinstance(a.get("evidence_features"), dict) else {}
            a_out = dict(a)
            a_out["id"] = f"{fid}:{tclass}:{idx}"
            a_out["feedback_key"] = key
            a_out["triage_status"] = fb["label"] if fb else "open"
            a_out["triage_note"] = fb.get("note", "") if fb else ""
            a_out["sensor_badge"] = sensor_badge(a)
            a_out["multi_sensor_confirmed"] = int(a.get("tool_agreement_count") or 1) >= 2
            a_out["mitre_attack"] = a.get("mitre_attack") or MITRE_ATTACK.get(tclass, "n/a")
            a_out["short_class"] = _short_class(tclass)
            a_out["src_port"] = a.get("src_port") if a.get("src_port") is not None else h.get("src_port")
            a_out["dst_port"] = a.get("dst_port") if a.get("dst_port") is not None else h.get("dst_port")
            a_out["flow_key"] = format_flow_key({
                "src_ip": a.get("src_ip"),
                "dst_ip": a.get("dst_ip"),
                "src_port": a_out["src_port"],
                "dst_port": a_out["dst_port"],
                "protocol": h.get("protocol") or a.get("protocol") or ev.get("protocol") or "TCP",
            })
            a_out["tls_fingerprint"] = h.get("tls_fingerprint") or ev.get("tls_fingerprint")
            a_out["tls_ja4"] = h.get("tls_ja4") or ev.get("tls_ja4")
            a_out["tls_ja3s"] = h.get("tls_ja3s") or ev.get("tls_ja3s")
            a_out["query_name"] = h.get("query_name") or a.get("query_name") or ev.get("query_name")
            a_out["repeat_count"] = int(a.get("repeat_count") or 1)
            # Check scoped audited rule match (allows threat_class-scoped mute patterns).
            matched_r, reason_r, rule_id = self._match_audited_rule(a_out, rules)
            if matched_r:
                a_out["policy_status"] = "suppressed_by_policy"
                a_out["policy_reason"] = reason_r
                a_out["muted_rule_id"] = rule_id
            elif a_out.get("policy_status") == "suppressed_by_policy":
                a_out["muted_rule_id"] = None
            else:
                a_out["muted_rule_id"] = None
            triggered_rule, why_fired, next_step = _why_and_next_step(a_out)
            a_out["triggered_rule"] = triggered_rule
            a_out["why_it_fired"] = why_fired
            a_out["suggested_next_step"] = next_step
            a_out["why_summary"] = f"{why_fired} Next: {next_step}"
            a_out["baseline_learning"] = bool(ev.get("baseline_learning"))
            a_out["metadata_only"] = True
            a_out["payload_decrypted"] = False
            a_out["advisory_mitigation"] = format_advisory_mitigation(a)
            out.append(_strip_payload_fields(a_out))
        return out

    def _build_incidents(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Group duplicate/related alerts into compact SOC Incidents."""
        groups: dict[tuple[str, str, str], list[dict[str, Any]]] = {}
        for a in alerts:
            tc = str(a.get("threat_class") or "")
            src = str(a.get("src_ip") or "?")
            dst = str(a.get("dst_ip") or "?")
            groups.setdefault((tc, src, dst), []).append(a)

        incidents: list[dict[str, Any]] = []
        for (tc, src, dst), rows in groups.items():
            # Representative latest alert (rows are chronological).
            rep = rows[-1]
            highest_sev = max(
                (str(r.get("severity") or "low").lower() for r in rows),
                key=lambda s: _SEV_RANK.get(s, 0),
            )
            max_conf = max(float(r.get("confidence") or 0.0) for r in rows)
            first_seen = str(rows[0].get("first_seen") or rows[0].get("timestamp") or "")
            last_seen = str(rows[-1].get("last_seen") or rows[-1].get("timestamp") or "")
            ep_first = parse_alert_epoch(first_seen)
            ep_last = parse_alert_epoch(last_seen)
            duration_s = round(max(0.0, ep_last - ep_first), 1) if (ep_first is not None and ep_last is not None) else 0.0
            repeat_total = sum(int(r.get("repeat_count") or 1) for r in rows)
            sensors_set: set[str] = set()
            for r in rows:
                for tok in str(r.get("sensor_badge") or "DG").split("+"):
                    if tok.strip():
                        sensors_set.add(tok.strip())
            sensor_order = [s for s in ("DG", "Z", "S") if s in sensors_set] + sorted(sensors_set - {"DG", "Z", "S"})
            agreement = max(int(r.get("tool_agreement_count") or 1) for r in rows)
            any_muted = any(r.get("policy_status") == "suppressed_by_policy" for r in rows)
            any_learning = all(bool(r.get("baseline_learning")) for r in rows)
            muted_reason = next((r.get("policy_reason") for r in rows if r.get("policy_reason")), None)
            muted_rule_id = next((r.get("muted_rule_id") for r in rows if r.get("muted_rule_id")), None)
            triage_status = rep.get("triage_status") or "open"
            if any_muted:
                triage_state = "muted"
            elif any_learning and triage_status == "open":
                triage_state = "baseline_learning"
            else:
                triage_state = triage_status
            inc_id = "inc-" + hashlib.sha256(f"{tc}|{src}|{dst}".encode("utf-8")).hexdigest()[:12]
            inc = {
                **rep,
                "incident_id": inc_id,
                "severity": highest_sev,
                "highest_severity": highest_sev,
                "confidence": round(max_conf, 3),
                "first_seen": first_seen,
                "last_seen": last_seen,
                "duration_s": duration_s,
                "repeat_count": repeat_total,
                "alert_count": len(rows),
                "alert_ids": [r["id"] for r in rows],
                "sensor_sources": sensor_order,
                "sensor_badge": "+".join(sensor_order) if sensor_order else "DG",
                "tool_agreement_count": agreement,
                "multi_sensor_confirmed": agreement >= 2,
                "triage_state": triage_state,
                "baseline_learning": any_learning,
                "muted_reason": muted_reason,
                "muted_rule_id": muted_rule_id,
                "metadata_only": True,
                "payload_decrypted": False,
            }
            inc["risk_score"] = _incident_risk_score(inc)
            incidents.append(inc)

        # Rank by composite risk score, then recency.
        incidents.sort(
            key=lambda i: (float(i.get("risk_score") or 0.0), parse_alert_epoch(i.get("last_seen")) or 0.0),
            reverse=True,
        )
        return incidents

    def get_alerts(
        self,
        *,
        severity: str | None = None,
        threat_class: str | None = None,
        multi_sensor_only: bool = False,
        time_window: str = "all",
        search: str = "",
    ) -> dict[str, Any]:
        with self.lock:
            all_alerts = self._enriched_alerts()
            sev_list = [s.strip().lower() for s in (severity or "").split(",") if s.strip()] or None
            cls_list = [c.strip() for c in (threat_class or "").split(",") if c.strip()] or None
            filtered = filter_alerts(
                all_alerts,
                severities=sev_list,
                threat_classes=cls_list,
                query=search.strip() or None,
            )
            if multi_sensor_only:
                filtered = [a for a in filtered if a.get("multi_sensor_confirmed")]
            win_map = {"1m": 60.0, "5m": 300.0, "15m": 900.0}
            win_s = win_map.get(str(time_window or "all").lower())
            if win_s is not None and filtered:
                epochs = [ep for a in filtered if (ep := parse_alert_epoch(a.get("timestamp"))) is not None]
                if epochs:
                    cutoff = max(epochs) - win_s
                    filtered = [
                        a for a in filtered
                        if (ep := parse_alert_epoch(a.get("timestamp"))) is None or ep >= cutoff
                    ]
            return {
                "total": len(all_alerts),
                "count": len(filtered),
                "alerts": list(reversed(filtered)),
                "metadata_only": True,
                "payload_decrypted": False,
            }

    def get_incidents(
        self,
        *,
        tab: str = "all",
        severity: str | None = None,
        threat_class: str | None = None,
        multi_sensor_only: bool = False,
        time_window: str = "all",
        search: str = "",
    ) -> dict[str, Any]:
        with self.lock:
            res = self.get_alerts(
                severity=severity,
                threat_class=threat_class,
                multi_sensor_only=multi_sensor_only,
                time_window=time_window,
                search=search,
            )
            chron = list(reversed(res["alerts"]))
            grouped = self._build_incidents(chron)
            counts = {
                "actionable": sum(1 for i in grouped if i["triage_state"] == "open"),
                "baseline_learning": sum(1 for i in grouped if i["triage_state"] == "baseline_learning"),
                "muted": sum(1 for i in grouped if i["triage_state"] in ("muted", "false_positive")),
                "escalated": sum(1 for i in grouped if i["triage_state"] == "escalated"),
                "all": len(grouped),
            }
            tab_l = str(tab or "all").strip().lower()
            if tab_l == "actionable":
                shown = [i for i in grouped if i["triage_state"] == "open"]
            elif tab_l == "baseline_learning":
                shown = [i for i in grouped if i["triage_state"] == "baseline_learning"]
            elif tab_l == "muted":
                shown = [i for i in grouped if i["triage_state"] in ("muted", "false_positive")]
            elif tab_l == "escalated":
                shown = [i for i in grouped if i["triage_state"] == "escalated"]
            else:
                shown = grouped
            return _strip_payload_fields({
                "tab": tab_l,
                "tab_counts": counts,
                "count": len(shown),
                "total_alerts": res["total"],
                "incidents": shown,
                "metadata_only": True,
                "payload_decrypted": False,
            })

    def get_alert_detail(self, alert_id: str) -> dict[str, Any]:
        with self.lock:
            alerts = self._enriched_alerts()
            target = next(
                (a for a in alerts if a["id"] == alert_id or a["feedback_key"] == alert_id),
                None,
            )
            if target is None:
                raise ValueError(f"Alert not found: {alert_id!r}")
            return _strip_payload_fields({
                "alert": target,
                "metadata_only": True,
                "payload_decrypted": False,
            })

    def get_overview(self, *, time_window: str = "all", multi_sensor_only: bool = False) -> dict[str, Any]:
        with self.lock:
            is_live = self._is_live()
            if is_live:
                pipe = self.live.pipeline
                snap = pipe.metrics.snapshot(
                    features_stats=pipe.features.stats(),
                    dedup_stats=pipe.deduplicator.stats(),
                )
                history = list(self.live.history)
                throughput_eps, mbps = self.live.current_pps_and_mbps()
                rate = self.live.rolling_rate_series()
                replay_info = {
                    "running": self.live.running,
                    "index": self.live.total_packets,
                    "total_events": self.live.total_packets,
                    "finished": False,
                    "truncated": False,
                    "adapter_format": f"Live ({self.live.interface_name or 'auto'})",
                    "fixture_error": self.live.error,
                    "tick_events": self.tick_events,
                }
            else:
                ctrl = self.controller
                snap = ctrl.pipeline.metrics.snapshot(
                    features_stats=ctrl.pipeline.features.stats(),
                    dedup_stats=ctrl.pipeline.deduplicator.stats(),
                )
                history = list(ctrl.history)
                elapsed = max(ctrl.processing_elapsed_s, 1e-6)
                throughput_eps = round(ctrl.index / elapsed, 1) if ctrl.index else 0.0
                total_bytes = sum(float(r.get("bytes_out") or 0) + float(r.get("bytes_in") or 0) for r in history)
                mbps = round((total_bytes * 8.0) / (elapsed * 1_000_000.0), 2) if ctrl.index and elapsed > 0 else 0.0
                if mbps > 10_000.0:
                    eps_vals = [float(r.get("epoch") or 0) for r in history if r.get("epoch")]
                    cap_dur = max((max(eps_vals) - min(eps_vals)) if len(eps_vals) >= 2 else 1.0, 1.0)
                    mbps = round((total_bytes * 8.0) / (cap_dur * 1_000_000.0), 2)
                rate = rate_series(history, bucket_seconds=5.0) if history else []
                replay_info = {
                    "running": self.running,
                    "index": ctrl.index,
                    "total_events": ctrl.total_events,
                    "finished": ctrl.finished,
                    "truncated": ctrl.truncated,
                    "adapter_format": format_display_name(ctrl.adapter_format),
                    "fixture_error": ctrl.fixture_error,
                    "tick_events": self.tick_events,
                }

            all_alerts = self._enriched_alerts()
            filtered_alerts = all_alerts
            if multi_sensor_only:
                filtered_alerts = [a for a in filtered_alerts if a.get("multi_sensor_confirmed")]
            win_map = {"1m": 60.0, "5m": 300.0, "15m": 900.0}
            win_s = win_map.get(str(time_window or "all").lower())
            if win_s is not None and filtered_alerts:
                epochs = [ep for a in filtered_alerts if (ep := parse_alert_epoch(a.get("timestamp"))) is not None]
                if epochs:
                    cutoff = max(epochs) - win_s
                    filtered_alerts = [
                        a for a in filtered_alerts
                        if (ep := parse_alert_epoch(a.get("timestamp"))) is None or ep >= cutoff
                    ]
            alerts = list(reversed(filtered_alerts))
            grouped_incidents = self._build_incidents(filtered_alerts)
            actionable_incidents = [i for i in grouped_incidents if i["triage_state"] == "open"]
            open_alerts = [
                a for a in alerts
                if (a.get("triage_status") or "open") == "open"
                and a.get("policy_status") != "suppressed_by_policy"
            ]
            doc = self._read_allowlist_doc()
            suppressed_policy = sum(1 for a in all_alerts if a.get("policy_status") == "suppressed_by_policy")
            confirmed = sum(1 for a in open_alerts if a.get("multi_sensor_confirmed"))

            pts = timeline_points(open_alerts)
            if win_s is not None and not is_live and (rate or pts):
                eps = [p["epoch"] for p in rate if p.get("epoch") is not None] + [
                    p["epoch"] for p in pts if p.get("epoch") is not None
                ]
                if eps:
                    cutoff = max(eps) - win_s
                    rate = [p for p in rate if p.get("epoch") is None or p["epoch"] >= cutoff]
                    pts = [p for p in pts if p.get("epoch") is None or p["epoch"] >= cutoff]

            cascade = snap.get("cascade") or {}
            cards = threat_analysis_cards(history, alerts)
            # Compute real protocol mix & alerts-by-class for spacious Monitor graphs.
            pm_counts: Counter[str] = Counter()
            for r in history:
                tg = _row_tag(r)
                if tg == "quic":
                    pm_counts["QUIC"] += 1
                elif tg == "tls":
                    pm_counts["TLS"] += 1
                elif tg == "dns":
                    pm_counts["DNS"] += 1
                else:
                    pm_counts[str(r.get("protocol") or "OTHER").upper()] += 1
            pm_total = max(1, sum(pm_counts.values()))
            protocol_mix = [
                {"protocol": k, "count": v, "pct": round(v * 100.0 / pm_total, 1)}
                for k, v in pm_counts.most_common(6)
            ]
            class_counts: Counter[str] = Counter(str(a.get("threat_class") or "") for a in open_alerts)
            alerts_by_class = [
                {"threat_class": tc, "label": _short_class(tc), "count": int(class_counts.get(tc, 0))}
                for tc in THREAT_CLASSES
            ]
            active_profile = (
                self.live.pipeline.config.detection_profile
                if is_live
                else self.controller.pipeline.config.detection_profile
            )
            preset_active = any(r.get("preset") == "public_wifi" for r in (doc.get("rules") or []))
            now_mono = time.monotonic()
            cached = getattr(self, "_sensors_cache", None)
            if cached is not None and (now_mono - cached[0]) < 3.0:
                raw_sensors = cached[1]
            else:
                raw_sensors = read_real_sensor_status(ROOT)
                self._sensors_cache = (now_mono, raw_sensors)
            sensors = [
                {
                    "name": str(s.get("name") or s.get("label") or "sensor"),
                    "status": str(s.get("status") or s.get("tone") or "idle") or "idle",
                    "detail": str(s.get("detail") or s.get("value") or "idle"),
                }
                for s in raw_sensors
            ]
            if is_live:
                sensors = [
                    {
                        "name": "tshark",
                        "status": "ok" if self.live.running else "idle",
                        "detail": (
                            f"{throughput_eps:.1f} pkt/s · {self.live.interface_name}"
                            if self.live.running
                            else (self.live.error or "paused")
                        ),
                    },
                    *[s for s in sensors if s.get("name") != "dumpcap"],
                ]
            baseline_state = (
                "warmed"
                if (snap.get("features") or {}).get("events", 0) >= 20
                else "warming"
            )
            return _strip_payload_fields({
                "source": self.active_source,
                "sources": discover_sources(),
                "replay": replay_info,
                "sensors": sensors,
                "kpis": {
                    "throughput_eps": throughput_eps,
                    "mbps": mbps,
                    "packets_seen": int(self.live.total_packets if is_live else snap.get("processed", 0)),
                    "parse_errors": int(snap.get("parse_errors", 0)) + (0 if is_live else int(self.controller.fixture_errors)),
                    "dropped_events": int(snap.get("dropped_events", 0)),
                    "active_alerts": len(open_alerts),
                    "active_incidents": len(actionable_incidents),
                    "total_alerts": len(all_alerts),
                    "multi_sensor_confirmed": confirmed,
                    "dedup_suppressed": int(snap.get("alerts_suppressed", 0)),
                    "allowlist_rules": len(doc.get("rules") or []) or (
                        len(doc.get("cidrs") or []) + len(doc.get("domains") or []) + len(doc.get("ports") or []) + len(doc.get("ja4s") or [])
                    ),
                    "policy_muted": suppressed_policy,
                    "baseline_state": baseline_state,
                    "p95_latency_ms": cascade.get("stage1_latency_ms_p95"),
                    "p50_latency_ms": cascade.get("stage1_latency_ms_p50"),
                    "tracked_keys": int((snap.get("features") or {}).get("pairs", 0)),
                    "max_keys": int((snap.get("features") or {}).get("max_keys", 4096)),
                },
                "cascade": cascade,
                "timeline": {
                    "rate": rate,
                    "alerts": pts,
                },
                "threat_cards": cards,
                "protocol_mix": protocol_mix,
                "alerts_by_class": alerts_by_class,
                "detection_profile": active_profile,
                "sensitivity_profile": active_profile,
                "public_wifi_preset_enabled": preset_active,
                "selected_incident": actionable_incidents[0] if actionable_incidents else None,
                "consensus_feed": actionable_incidents[:12],
                "metadata_only": True,
                "payload_decrypted": False,
                "no_inline_enforcement": True,
            })

    # ------------------------------------------------------------ Wireshark-grade traffic explorer
    def get_traffic(
        self,
        *,
        display_filter: str = "",
        mode: str = "packets",
        limit: int = 200,
        validate_only: bool = False,
    ) -> dict[str, Any]:
        with self.lock:
            valid, err = _validate_display_filter(display_filter)
            if validate_only:
                return {
                    "display_filter": display_filter,
                    "filter_valid": valid,
                    "filter_error": err,
                    "filter_hints": FILTER_HINTS,
                }
            if self._is_live():
                history = list(self.live.history)
                live_alerts = list(self.live.alerts)
                fmt_clean = f"Live ({self.live.interface_name or 'auto'})"
            else:
                history = list(self.controller.history)
                live_alerts = self.controller.alerts
                fmt_raw = self.controller.adapter_format or "unknown"
                fmt_clean = "PCAP / pcapng" if "pcap" in fmt_raw.lower() else format_display_name(fmt_raw)

            mode_l = "flows" if str(mode or "").strip().lower() == "flows" else "packets"
            if mode_l == "flows":
                base_rows = aggregate_events_to_flows(history, idle_timeout_s=15.0, max_flows=4096)
            else:
                base_rows = []
                prev_ep: float | None = None
                for r in history:
                    ep = r.get("epoch")
                    if ep is None:
                        ep = parse_alert_epoch(r.get("timestamp"))
                    dt_ms = round(max(0.0, (float(ep) - prev_ep) * 1000.0), 2) if (ep is not None and prev_ep is not None) else 0.0
                    if ep is not None:
                        prev_ep = float(ep)
                    copy_r = dict(r)
                    copy_r["delta_t_ms"] = dt_ms
                    copy_r["flow_key"] = format_flow_key(r)
                    base_rows.append(copy_r)

            if display_filter.strip() and valid:
                filtered = [r for r in base_rows if _match_filter_expr(r, display_filter)]
            elif display_filter.strip() and not valid:
                filtered = []
            else:
                filtered = base_rows

            # Protocol hierarchy stacked bar (across full capture in current mode).
            proto_counts: Counter[str] = Counter()
            for r in base_rows:
                tag = _row_tag(r)
                if tag == "quic":
                    proto_counts["QUIC"] += 1
                elif tag == "tls":
                    proto_counts["TLS"] += 1
                elif tag == "dns":
                    proto_counts["DNS"] += 1
                else:
                    proto_counts[str(r.get("protocol") or "OTHER").upper()] += 1
            total_proto = max(1, sum(proto_counts.values()))
            protocol_hierarchy = [
                {"protocol": k, "count": v, "pct": round(v * 100.0 / total_proto, 1)}
                for k, v in proto_counts.most_common(8)
            ]

            # Top conversations by packet/byte volume.
            conv_map: dict[str, dict[str, Any]] = {}
            for r in history:
                fk = format_flow_key(r)
                c = conv_map.get(fk)
                if c is None:
                    c = {
                        "flow_key": fk,
                        "src_ip": r.get("src_ip") or "?",
                        "dst_ip": r.get("dst_ip") or "?",
                        "src_port": r.get("src_port"),
                        "dst_port": r.get("dst_port"),
                        "protocol": r.get("protocol") or "?",
                        "packets": 0,
                        "bytes_out": 0.0,
                        "bytes_in": 0.0,
                        "alerts": 0,
                    }
                    conv_map[fk] = c
                c["packets"] += int(r.get("packets") or 1)
                c["bytes_out"] += float(r.get("bytes_out") or 0.0)
                c["bytes_in"] += float(r.get("bytes_in") or 0.0)
                c["alerts"] += int(r.get("alerts") or 0)
            top_conversations = sorted(
                conv_map.values(),
                key=lambda x: (x["alerts"], x["bytes_out"] + x["bytes_in"], x["packets"]),
                reverse=True,
            )[:15]

            rows: list[dict[str, Any]] = []
            for idx, r in enumerate(filtered[-limit:]):
                rows.append({
                    "index": idx + 1,
                    "timestamp": r.get("timestamp"),
                    "flow_id": r.get("flow_id"),
                    "flow_key": r.get("flow_key") or format_flow_key(r),
                    "protocol": r.get("protocol") or "?",
                    "src_ip": r.get("src_ip"),
                    "src_port": r.get("src_port"),
                    "dst_ip": r.get("dst_ip"),
                    "dst_port": r.get("dst_port"),
                    "bytes_out": r.get("bytes_out"),
                    "bytes_in": r.get("bytes_in"),
                    "packets": r.get("packets") or 1,
                    "delta_t_ms": r.get("delta_t_ms") or 0.0,
                    "duration_ms": r.get("duration_ms"),
                    "tcp_flags": r.get("tcp_flags"),
                    "syn_ratio": r.get("syn_ratio"),
                    "query_name": r.get("query_name"),
                    "record_type": r.get("record_type"),
                    "tls_version": r.get("tls_version"),
                    "tls_sni": r.get("tls_sni"),
                    "tls_ja4": r.get("tls_ja4"),
                    "tls_fingerprint": r.get("tls_fingerprint"),
                    "tls_ja3s": r.get("tls_ja3s"),
                    "alerts": int(r.get("alerts") or 0),
                    "row_tag": _row_tag(r),
                    "info_summary": _row_info(r),
                    "packet_sizes": r.get("packet_sizes") or [],
                    "dissection": build_dissection_tree(r, live_alerts),
                })

            summary = entity_summary(history)
            top_dsts = top_destinations(history, limit=8)
            analytics = _build_traffic_analytics(history)
            return _strip_payload_fields({
                "mode": mode_l,
                "format_label": fmt_clean,
                "total_events": len(base_rows),
                "matched_events": len(filtered),
                "display_filter": display_filter,
                "filter_valid": valid,
                "filter_error": err,
                "filter_hints": FILTER_HINTS,
                "protocol_hierarchy": protocol_hierarchy,
                "top_conversations": top_conversations,
                "summary": summary,
                "top_destinations": top_dsts,
                "analytics": analytics,
                "packets": list(reversed(rows)),
                "metadata_only": True,
                "payload_decrypted": False,
                "payload_bytes_stored": 0,
            })

    def get_flow_stream(self, flow_key: str) -> dict[str, Any]:
        """Follow Flow metadata-only stream: ordered packets matching 5-tuple or host pair."""
        with self.lock:
            target = unquote(flow_key).strip()
            history = list(self.live.history) if self._is_live() else list(self.controller.history)
            # Match exact flow_key first; fall back to bidirectional host-pair match.
            matched = [r for r in history if format_flow_key(r) == target]
            if not matched and "->" in target:
                lhs, rhs = target.split("->", 1)

                def _extract_ip(part: str) -> str:
                    p = part.strip().split("/")[0].strip()
                    if p.startswith("[") and "]" in p:
                        return p[1:p.index("]")]
                    return p.rsplit(":", 1)[0] if p.count(":") == 1 else p

                src_ip = _extract_ip(lhs)
                dst_ip = _extract_ip(rhs)
                matched = [
                    r for r in history
                    if (str(r.get("src_ip") or "") == src_ip and str(r.get("dst_ip") or "") == dst_ip)
                    or (str(r.get("src_ip") or "") == dst_ip and str(r.get("dst_ip") or "") == src_ip)
                ]
            if not matched:
                # Match by flow_id fallback
                matched = [r for r in history if str(r.get("flow_id") or "") == target]
            stream: list[dict[str, Any]] = []
            prev_ep: float | None = None
            total_bytes_out = 0.0
            total_bytes_in = 0.0
            packet_sizes: list[int] = []
            for idx, r in enumerate(matched[-200:]):
                ep = r.get("epoch")
                if ep is None:
                    ep = parse_alert_epoch(r.get("timestamp"))
                dt_ms = round(max(0.0, (float(ep) - prev_ep) * 1000.0), 2) if (ep is not None and prev_ep is not None) else 0.0
                if ep is not None:
                    prev_ep = float(ep)
                bo = float(r.get("bytes_out") or 0.0)
                bi = float(r.get("bytes_in") or 0.0)
                total_bytes_out += bo
                total_bytes_in += bi
                packet_sizes.append(int(round(bo + bi)))
                stream.append({
                    "seq": idx + 1,
                    "timestamp": r.get("timestamp"),
                    "flow_id": r.get("flow_id"),
                    "src_ip": r.get("src_ip"),
                    "src_port": r.get("src_port"),
                    "dst_ip": r.get("dst_ip"),
                    "dst_port": r.get("dst_port"),
                    "protocol": r.get("protocol"),
                    "tcp_flags": r.get("tcp_flags"),
                    "bytes_out": r.get("bytes_out"),
                    "bytes_in": r.get("bytes_in"),
                    "delta_t_ms": dt_ms,
                    "tls_ja4": r.get("tls_ja4"),
                    "tls_version": r.get("tls_version"),
                    "query_name": r.get("query_name"),
                    "info_summary": _row_info(r),
                    "alerts": int(r.get("alerts") or 0),
                })
            return _strip_payload_fields({
                "flow_key": target,
                "packet_count": len(stream),
                "total_bytes_out": round(total_bytes_out, 2),
                "total_bytes_in": round(total_bytes_in, 2),
                "packet_sizes": packet_sizes,
                "stream": stream,
                "metadata_only": True,
                "payload_decrypted": False,
                "payload_bytes_stored": 0,
            })

    # ------------------------------------------------------------ ML / Benchmark / Mitigation / Triage
    def get_ml(self) -> dict[str, Any]:
        with self.lock:
            eval_path = self.bundle_dir / "evaluation_report.json"
            report: dict[str, Any] = {}
            if eval_path.is_file():
                try:
                    report = json.loads(eval_path.read_text(encoding="utf-8"))
                except Exception:
                    report = {}
            dga_path = ROOT / "var" / "reports" / "dga_gbdt_report.json"
            exfil_path = ROOT / "var" / "reports" / "exfil_iforest.json"
            dga_report = json.loads(dga_path.read_text(encoding="utf-8")) if dga_path.is_file() else None
            exfil_report = json.loads(exfil_path.read_text(encoding="utf-8")) if exfil_path.is_file() else None
            pipe = self.live.pipeline if self._is_live() else self.controller.pipeline
            snap = pipe.metrics.snapshot()
            return _strip_payload_fields({
                "bundle_dir": "models_bundle/",
                "bundle_present": (self.bundle_dir / "bundle.json").is_file(),
                "report": report,
                "dga_gbdt": dga_report,
                "exfil_iforest": exfil_report,
                "cascade": snap.get("cascade") or {},
                "last_scoring": self._ml_cache,
                "production_accuracy_claim": False,
                "threat_order": list(THREAT_CLASSES),
            })

    def score_current_capture(self) -> dict[str, Any]:
        with self.lock:
            if self.active_source.get("id") == "none":
                raise ValueError("No capture source loaded. Select a source or upload a PCAP first.")
            if not (self.bundle_dir / "bundle.json").is_file():
                raise ValueError("models_bundle/bundle.json is missing.")
            bundle = ModelBundle.load(self.bundle_dir)
            if self._is_live():
                records = list(self.live.history)[-500:]
                heuristic_flows = {str(a.get("flow_id")) for a in self.live.alerts if a.get("flow_id")}
            else:
                adapter = create_adapter(self.controller.fixture_path, format="auto", source_id="api-ml-scoring")
                records = list(export_feature_records(adapter, source_id="api-ml-scoring"))[:500]
                heuristic_flows = {str(a.get("flow_id")) for a in self.controller.alerts if a.get("flow_id")}
            result = score_bundle_records(bundle, records)
            flagged = [p for p in result.get("predictions", []) if p.get("flagged")]
            flagged_flows = {str(p.get("flow_id")) for p in flagged}
            summary = {
                "records_scored": int(result.get("records_scored", 0)),
                "records_flagged": int(result.get("records_flagged", 0)),
                "heuristic_overlap": len(flagged_flows & heuristic_flows),
                "heuristic_flows": len(heuristic_flows),
                "confidence_semantics": result.get("confidence_semantics", "calibrated_model_probability"),
                "flagged_sample": flagged[:25],
                "advisory_only": True,
                "production_accuracy_claim": False,
            }
            self._ml_cache = summary
            return _strip_payload_fields(summary)

    def get_benchmark(self) -> dict[str, Any]:
        reports: dict[str, Any] = {}
        mapping = {
            "mawi_2025": ROOT / "var" / "reports" / "mawi_bench.json",
            "heavy_validation": ROOT / "var" / "reports" / "heavy_validation.json",
            "live_wifi_validation": ROOT / "var" / "reports" / "live_wifi_validation.json",
            "ablation": ROOT / "var" / "reports" / "ablation.json",
            "full_test_matrix": ROOT / "var" / "reports" / "full_test_matrix.json",
        }
        for key, path in mapping.items():
            if path.is_file():
                try:
                    reports[key] = json.loads(path.read_text(encoding="utf-8"))
                except Exception:
                    reports[key] = None
            else:
                reports[key] = None
        return _strip_payload_fields({
            "reports": reports,
            "safety": safety_summary(),
            "production_accuracy_claim": False,
        })

    def get_storage_layout(self) -> dict[str, Any]:
        """Return exact local folder & file paths used by DiodeGuard (100% local, zero cloud)."""
        entries_spec = [
            ("Triage Feedback", "file", self.feedback_path, "Ack / False Pos / Escalate / Open labels"),
            ("Allowlist Rules", "file", self.allowlist_path, "Audited, reversible mute patterns"),
            ("Live Alert Log (SHA-256)", "file", ROOT / "var" / "state" / "alerts_live.jsonl", "Append-only hash-chained live alerts"),
            ("Uploaded Captures", "dir", ROOT / "var" / "uploads", "Locally staged PCAP/pcapng uploads"),
            ("Live Capture Spool", "dir", ROOT / "var" / "spool", "Passive dumpcap/loopback .pcapng drops"),
            ("Lab Corpus", "dir", ROOT / "var" / "corpus", "Heavy labeled PCAP + Suricata eve.json"),
            ("Datasets", "dir", ROOT / "var" / "datasets", "IoT-23, CTU-13, DGA, Tranco, MAWI, CIC"),
            ("Reports", "dir", ROOT / "var" / "reports", "Validation, ablation, stress & soak JSON"),
            ("ML Model Bundle", "dir", self.bundle_dir, "Trained bundle.json, GBDT & eval report"),
            ("Saved Exports", "dir", ROOT / "var" / "exports", "Advisory rule packs & filtered JSONL"),
        ]
        items: list[dict[str, Any]] = []
        for label, kind, path, purpose in entries_spec:
            exists = path.is_file() if kind == "file" else path.is_dir()
            files_count = 0
            size_bytes = 0
            if kind == "file" and exists:
                files_count = 1
                try:
                    size_bytes = path.stat().st_size
                except OSError:
                    pass
            elif kind == "dir" and exists:
                try:
                    for p in path.iterdir():
                        if p.is_file():
                            files_count += 1
                            size_bytes += p.stat().st_size
                except OSError:
                    pass
            items.append({
                "label": label,
                "kind": kind,
                "path": str(path),
                "exists": exists,
                "files": files_count,
                "size_bytes": size_bytes,
                "purpose": purpose,
            })
        return {
            "root": str(ROOT),
            "local_only": True,
            "payload_bytes_stored": 0,
            "items": items,
        }

    def get_mitigation_pack(self, fmt: str) -> tuple[str, str, str]:
        with self.lock:
            alerts = self._enriched_alerts()
            pack = build_mitigation_rule_pack(alerts)
            key = fmt.strip().lower()
            exports_dir = ROOT / "var" / "exports"
            exports_dir.mkdir(parents=True, exist_ok=True)
            if key == "nftables":
                content, filename = pack["nftables_script"], "diodeguard_advisory.nft"
            elif key == "iptables":
                content, filename = pack["iptables_script"], "diodeguard_advisory_iptables.sh"
            elif key == "suricata":
                content, filename = pack["suricata_rules"], "diodeguard_advisory.rules"
            elif key in ("winfw", "windows", "powershell"):
                content, filename = pack["windows_firewall_ps1"], "diodeguard_advisory_fw.ps1"
            else:
                raise ValueError(f"Unsupported mitigation pack format: {fmt!r}")
            try:
                (exports_dir / filename).write_text(
                    "# advisory_only: true | executed: false\n" + content,
                    encoding="utf-8",
                )
            except OSError:
                pass
            return content, filename, "text/plain"

    def record_triage(self, *, alert_id: str, label: str, note: str = "") -> dict[str, Any]:
        with self.lock:
            norm_label = _norm_triage(label)
            alerts = self._enriched_alerts()
            target = next(
                (a for a in alerts if a["id"] == alert_id or a["feedback_key"] == alert_id),
                None,
            )
            if target is not None:
                entry = append_feedback(self.feedback_path, alert=target, label=norm_label, note=note)
                # Also record the group key if it matches a single-alert incident so Undo works cleanly.
                return {
                    "ok": True,
                    "stored_locally": str(self.feedback_path),
                    "entry": entry,
                    "network_action_taken": False,
                }
            # Allow triaging by incident_id: persist on the exact (threat_class, src_ip, dst_ip)
            # group key so live updates don't resurrect it and sibling incidents aren't affected.
            incidents = self._build_incidents(alerts)
            inc = next((i for i in incidents if i.get("incident_id") == alert_id), None)
            if inc is None:
                raise ValueError(f"Alert not found: {alert_id!r}")
            tc = str(inc.get("threat_class") or "")
            src_s = str(inc.get("src_ip") or "?")
            dst_s = str(inc.get("dst_ip") or "?")
            inc_group_alert = dict(inc)
            inc_group_alert["deduplication_key"] = f"incident|{tc}|{src_s}|{dst_s}"
            last_entry = append_feedback(self.feedback_path, alert=inc_group_alert, label=norm_label, note=note)
            return {
                "ok": True,
                "stored_locally": str(self.feedback_path),
                "entry": last_entry,
                "network_action_taken": False,
            }
