from __future__ import annotations

import base64
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import string
from typing import Any, Iterator

from .schema import THREAT_CLASSES

SYNTHETIC_DISCLOSURE = (
    "Synthetic deterministic fixtures for local testing/benchmarking only; "
    "metrics on this data are not production accuracy."
)


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%f"
    )[:-3] + "Z"


def _benign_event(rng: random.Random, epoch: float, index: int) -> dict[str, Any]:
    src = f"198.51.{rng.randint(100, 199)}.{rng.randint(1, 254)}"
    dst = f"203.0.113.{rng.randint(1, 250)}"
    dst_port = rng.choice((443, 443, 80, 8080, 8443, 53, 22, 123))
    protocol = "UDP" if dst_port in (53, 123) else "TCP"
    bytes_out = rng.randint(200, 20000)
    bytes_in = rng.randint(200, 40000)
    event: dict[str, Any] = {
        "timestamp": _iso(epoch),
        "flow_id": f"synth-{index:07d}",
        "src_ip": src,
        "dst_ip": dst,
        "src_port": rng.randint(1024, 65000),
        "dst_port": dst_port,
        "protocol": protocol,
        "packets": rng.randint(1, 40),
        "bytes_out": bytes_out,
        "bytes_in": bytes_in,
        "duration_ms": rng.randint(1, 900),
        "direction": "observed",
        "event_type": "flow",
    }
    if dst_port == 53:
        event.update({
            "event_type": "dns",
            "query_name": f"host{rng.randint(1, 900)}.example.test",
            "record_type": rng.choice(("A", "AAAA", "TXT")),
        })
    elif dst_port in (443, 8443):
        event.update({
            "tls_fingerprint": f"ja3-{rng.randint(1, 24):032x}",
            "tls_version": "TLS1.3",
            "tls_sni": f"service{rng.randint(1, 50)}.example.test",
        })
    return event


def iter_traffic_events(
    total_events: int,
    *,
    seed: int = 1337,
    start_epoch: float = 1700000000.0,
) -> Iterator[dict[str, Any]]:
    """Deterministically generate mixed benign/attack metadata events.

    Events are strictly time-ordered and cover benign background plus periodic
    scan, DDoS burst, beaconing, suspicious DNS, rare TLS metadata, and
    exfiltration patterns. No payload fields are produced.
    """
    total = max(0, int(total_events))
    rng = random.Random(seed)
    t = float(start_epoch)
    emitted = 0
    chunk_index = 0
    while emitted < total:
        chunk_index += 1
        # 25-event reconnaissance fan-out from one source.
        scan_src = f"198.51.100.{(200 + chunk_index) % 250}"
        for i in range(25):
            if emitted >= total:
                return
            t += 0.04
            emitted += 1
            yield {
                "timestamp": _iso(t),
                "flow_id": f"synth-{emitted:07d}",
                "src_ip": scan_src,
                "dst_ip": f"203.0.113.{i % 200 + 1}",
                "src_port": 40000 + i,
                "dst_port": 1000 + i,
                "protocol": "TCP",
                "packets": 1,
                "bytes_out": 120,
                "bytes_in": 0,
                "duration_ms": 2,
                "tcp_flags": "SYN",
                "syn": True,
                "connection_outcome": "failed",
                "direction": "observed",
                "event_type": "flow",
            }
        # Broad-source short burst toward one destination.
        for i in range(30):
            if emitted >= total:
                return
            t += 0.02
            emitted += 1
            yield {
                "timestamp": _iso(t),
                "flow_id": f"synth-{emitted:07d}",
                "src_ip": f"10.{(chunk_index + i) % 250}.0.{i + 1}",
                "dst_ip": "203.0.113.250",
                "src_port": 30000 + i,
                "dst_port": 443,
                "protocol": "TCP",
                "packets": 2,
                "bytes_out": 500,
                "bytes_in": 0,
                "duration_ms": 5,
                "syn": True,
                "direction": "observed",
                "event_type": "flow",
            }
        # Regular beacon pair.
        beacon_src = f"198.51.100.{(210 + chunk_index) % 250}"
        beacon_dst = f"203.0.113.{(200 + chunk_index) % 250}"
        for i in range(8):
            if emitted >= total:
                return
            t += 1.0
            emitted += 1
            yield {
                "timestamp": _iso(t),
                "flow_id": f"synth-{emitted:07d}",
                "src_ip": beacon_src,
                "dst_ip": beacon_dst,
                "src_port": 50000 + i,
                "dst_port": 443,
                "protocol": "TCP",
                "packets": 4,
                "bytes_out": 800,
                "bytes_in": 600,
                "duration_ms": 50,
                "direction": "observed",
                "event_type": "flow",
            }
        # Suspicious DNS query (long random-looking label).
        for i in range(2):
            if emitted >= total:
                return
            t += 0.1
            emitted += 1
            token = "".join(rng.choice(string.ascii_lowercase + string.digits) for _ in range(48))
            yield {
                "timestamp": _iso(t),
                "flow_id": f"synth-{emitted:07d}",
                "src_ip": f"198.51.100.{50 + i}",
                "dst_ip": "203.0.113.53",
                "src_port": 53000 + i,
                "dst_port": 53,
                "protocol": "UDP",
                "packets": 1,
                "bytes_out": 90,
                "bytes_in": None,
                "event_type": "dns",
                "query_name": f"{token}.tunnel.example.test",
                "record_type": "TXT",
            }
        # Rare metadata TLS fingerprint flows.
        for i in range(2):
            if emitted >= total:
                return
            t += 0.1
            emitted += 1
            yield {
                "timestamp": _iso(t),
                "flow_id": f"synth-{emitted:07d}",
                "src_ip": f"198.51.100.{60 + i}",
                "dst_ip": f"203.0.113.{120 + i}",
                "src_port": 44000 + i,
                "dst_port": 8443,
                "protocol": "TCP",
                "packets": 6,
                "bytes_out": rng.randint(300, 900),
                "bytes_in": rng.randint(200, 700),
                "duration_ms": 60,
                "tls_fingerprint": f"ja3-{chunk_index:032x}",
                "tls_version": "TLS1.3",
                "tls_sni": "rare.example.test",
                "tls_fingerprint_rare": True,
                "event_type": "flow",
            }
        # Outbound-heavy flow.
        if emitted < total:
            t += 0.1
            emitted += 1
            yield {
                "timestamp": _iso(t),
                "flow_id": f"synth-{emitted:07d}",
                "src_ip": f"198.51.100.{70 + chunk_index % 20}",
                "dst_ip": "203.0.113.240",
                "src_port": 45000 + chunk_index,
                "dst_port": 443,
                "protocol": "TCP",
                "packets": 150,
                "bytes_out": 240000,
                "bytes_in": 120,
                "duration_ms": 4000,
                "direction": "observed",
                "event_type": "flow",
            }
        # Remaining slots are benign background flows; every chunk uses a fixed
        # size of 128 events so the attack ratio is stable across corpus sizes.
        benign_needed = max(0, 128 - 25 - 30 - 8 - 4 - 1)
        for _ in range(benign_needed):
            if emitted >= total:
                return
            t += 0.02
            emitted += 1
            yield _benign_event(rng, t, emitted)


def generate_traffic_lines(
    total_events: int,
    *,
    seed: int = 1337,
    start_epoch: float = 1700000000.0,
) -> list[str]:
    return [
        json.dumps(event, separators=(",", ":"))
        for event in iter_traffic_events(
            total_events, seed=seed, start_epoch=start_epoch
        )
    ]


def write_traffic_jsonl(
    path: str | Path,
    total_events: int,
    *,
    seed: int = 1337,
    start_epoch: float = 1700000000.0,
) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as handle:
        for line in generate_traffic_lines(
            total_events, seed=seed, start_epoch=start_epoch
        ):
            handle.write(line + "\n")
    return output


def _clamp(value: float, low: float = 0.0) -> float:
    return round(max(low, value), 4)


def _benign_features(rng: random.Random) -> dict[str, Any]:
    is_dns = rng.random() < 0.2
    is_tls = rng.random() < 0.3
    return {
        "window_event_count": rng.randint(1, 18),
        "unique_sources": rng.randint(1, 9),
        "source_entropy": _clamp(rng.uniform(0.0, 2.8)),
        "flows_per_sec": _clamp(rng.uniform(0.1, 3.5)),
        "packets_per_sec": _clamp(rng.uniform(1.0, 30.0)),
        "bytes_per_sec": _clamp(rng.uniform(100.0, 8000.0)),
        "rate_change_vs_baseline": _clamp(rng.uniform(0.4, 3.4)),
        "syn_ratio": _clamp(rng.uniform(0.0, 0.45)),
        "source_host_fanout": rng.randint(1, 7),
        "source_port_fanout": rng.randint(1, 8),
        "source_fanout_rate_per_s": _clamp(rng.uniform(0.0, 0.35)),
        "source_distinct_services": rng.randint(1, 5),
        "connection_failure_ratio": _clamp(rng.uniform(0.0, 0.35)),
        "pair_flow_count": rng.randint(1, 3),
        "pair_interarrival_mean_s": _clamp(rng.uniform(1.0, 120.0)),
        "pair_interarrival_cv": _clamp(rng.uniform(0.3, 1.4)),
        "pair_interval_regularity": _clamp(rng.uniform(0.0, 0.7)),
        "pair_bytes_cv": _clamp(rng.uniform(0.1, 0.9)),
        "pair_packets_cv": _clamp(rng.uniform(0.1, 0.9)),
        "dns_query_length": rng.randint(8, 40) if is_dns else None,
        "dns_query_entropy": _clamp(rng.uniform(2.0, 3.9)) if is_dns else None,
        "dns_ngram_rarity": _clamp(rng.uniform(0.0, 0.65)) if is_dns else None,
        "dns_unique_subdomains": rng.randint(0, 3) if is_dns else None,
        "dns_max_label_length": rng.randint(4, 22) if is_dns else None,
        "dns_queries_per_minute": rng.randint(0, 5) if is_dns else None,
        "out_in_byte_ratio": _clamp(rng.uniform(0.05, 5.0)),
        "sustained_bytes_out": _clamp(rng.uniform(100.0, 80000.0)),
        "sustained_out_in_ratio": _clamp(rng.uniform(0.05, 4.0)),
        "large_flow_count": rng.randint(0, 1),
        "baseline_deviation": _clamp(rng.uniform(0.0, 2.4)) if rng.random() < 0.8 else None,
        "tls_timing_cv": _clamp(rng.uniform(0.35, 1.1)) if is_tls else None,
        "tls_packet_size_cv": _clamp(rng.uniform(0.1, 0.8)) if is_tls else None,
        "tls_fingerprint_prevalence": _clamp(rng.uniform(0.01, 0.6)) if is_tls else None,
        "tls_fingerprint_seen_count": rng.randint(4, 120) if is_tls else None,
    }


def _class_specific(rng: random.Random, threat_class: str) -> dict[str, Any]:
    features = _benign_features(rng)
    if threat_class == "ddos":
        features.update({
            "window_event_count": rng.randint(45, 220),
            "unique_sources": rng.randint(20, 90),
            "source_entropy": _clamp(rng.uniform(2.8, 5.6)),
            "flows_per_sec": _clamp(rng.uniform(12.0, 90.0)),
            "packets_per_sec": _clamp(rng.uniform(60.0, 900.0)),
            "bytes_per_sec": _clamp(rng.uniform(5000.0, 120000.0)),
            "rate_change_vs_baseline": _clamp(rng.uniform(2.4, 11.0)),
            "syn_ratio": _clamp(rng.uniform(0.3, 0.95)),
        })
    elif threat_class == "reconnaissance":
        features.update({
            "source_host_fanout": rng.randint(16, 70),
            "source_port_fanout": rng.randint(20, 90),
            "source_fanout_rate_per_s": _clamp(rng.uniform(0.4, 4.5)),
            "source_distinct_services": rng.randint(9, 34),
            "connection_failure_ratio": _clamp(rng.uniform(0.25, 1.0)),
            "unique_sources": rng.randint(1, 3),
        })
    elif threat_class == "c2_beaconing":
        features.update({
            "pair_flow_count": rng.randint(3, 14),
            "pair_interarrival_mean_s": _clamp(rng.uniform(5.0, 130.0)),
            "pair_interarrival_cv": _clamp(rng.uniform(0.0, 0.18)),
            "pair_interval_regularity": _clamp(rng.uniform(0.82, 1.0)),
            "pair_bytes_cv": _clamp(rng.uniform(0.01, 0.2)),
            "pair_packets_cv": _clamp(rng.uniform(0.01, 0.2)),
        })
    elif threat_class == "dga_dns_tunnelling":
        features.update({
            "dns_query_length": rng.randint(30, 72),
            "dns_query_entropy": _clamp(rng.uniform(3.2, 4.95)),
            "dns_ngram_rarity": _clamp(rng.uniform(0.72, 1.0)),
            "dns_unique_subdomains": rng.randint(1, 16),
            "dns_max_label_length": rng.randint(18, 50),
            "dns_queries_per_minute": rng.randint(2, 22),
        })
    elif threat_class == "encrypted_session_anomaly":
        features.update({
            "tls_fingerprint_prevalence": _clamp(rng.uniform(0.0, 0.02)),
            "tls_fingerprint_seen_count": rng.randint(0, 1),
            "tls_timing_cv": _clamp(rng.uniform(0.0, 0.22)),
            "tls_packet_size_cv": _clamp(rng.uniform(0.85, 2.6)),
            "pair_flow_count": rng.randint(2, 6),
        })
    elif threat_class == "data_exfiltration":
        features.update({
            "out_in_byte_ratio": _clamp(rng.uniform(4.0, 65.0)),
            "sustained_bytes_out": _clamp(rng.uniform(90000.0, 2500000.0)),
            "sustained_out_in_ratio": _clamp(rng.uniform(3.5, 55.0)),
            "large_flow_count": rng.randint(1, 10),
            "baseline_deviation": _clamp(rng.uniform(1.8, 13.0)),
        })
    elif threat_class != "benign":
        raise ValueError(f"unknown threat class {threat_class!r}")
    return features


def generate_feature_dataset(
    samples_per_class: int = 120,
    *,
    seed: int = 1337,
    start_epoch: float = 1700000000.0,
) -> list[dict[str, Any]]:
    """Generate a deterministic labeled feature dataset for model exercises.

    Records are interleaved per class so the time-ordered train/validation split
    contains every class in both partitions. This is synthetic fixture data;
    evaluation numbers on it are not production accuracy.
    """
    count = max(1, int(samples_per_class))
    rng = random.Random(seed)
    classes = ("benign",) + tuple(THREAT_CLASSES)
    pools: dict[str, list[dict[str, Any]]] = {cls: [] for cls in classes}
    for cls in classes:
        for index in range(count):
            features = (
                _benign_features(rng)
                if cls == "benign"
                else _class_specific(rng, cls)
            )
            pools[cls].append({
                "flow_id": f"synthetic-{cls}-{index:04d}",
                "label": 0 if cls == "benign" else 1,
                "threat_class": cls,
                "scenario_id": "synthetic-fixture",
                "features": features,
            })
    records: list[dict[str, Any]] = []
    offsets = {cls: 0 for cls in classes}
    cycle = 0
    while any(offsets[cls] < count for cls in classes):
        order = list(classes)
        rng.shuffle(order)
        for cls in order:
            if offsets[cls] >= count:
                continue
            record = dict(pools[cls][offsets[cls]])
            offsets[cls] += 1
            record["timestamp"] = _iso(start_epoch + len(records) * 1.0)
            records.append(record)
        cycle += 1
    return records


def write_feature_dataset(
    path: str | Path,
    samples_per_class: int = 120,
    *,
    seed: int = 1337,
) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("w", encoding="utf-8", newline="\n") as handle:
        for record in generate_feature_dataset(
            samples_per_class, seed=seed
        ):
            handle.write(json.dumps(record, sort_keys=True) + "\n")
    return output
