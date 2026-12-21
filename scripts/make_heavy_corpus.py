#!/usr/bin/env python3
"""Generate a labeled, production-heavy passive wire-format corpus (Tier A).

Produces three local files inside ``--output-dir`` (no network traffic is sent):
  1. ``heavy_labeled.pcap``       — genuine Ethernet/IP/TCP/UDP bytes readable in Wireshark.
  2. ``ground_truth_labels.jsonl`` — companion labeled event stream for Precision/Recall/F1/FPR
                                     measurement and ML retraining (time-ordered split).
  3. ``heavy_suricata_eve.json``  — simulated passive Suricata ``eve.json`` records overlapping
                                     selected incidents for cross-sensor consensus verification.

All IP addresses use RFC 5737 documentation ranges (192.0.2.0/24, 198.51.100.0/24,
203.0.113.0/24). Generated metrics are corpus-only and explicitly NOT production claims.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import struct
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from scripts.make_wire_capture import (  # noqa: E402
    _dns_query,
    _quic_initial,
    _tcp,
    _tls_client_hello,
    _udp,
)

BASE_EPOCH = 1797753600.0  # 2026-12-20T08:00:00Z


def _iso(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _write_pcap(path: Path, packets: list[tuple[float, bytes]]) -> None:
    header = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for ts, frame in packets:
        sec = int(ts)
        usec = int((ts - sec) * 1_000_000)
        chunks.append(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def _tls_server_hello(cipher: int = 0x1301) -> bytes:
    ext = struct.pack("!HHH", 0x002B, 2, 0x0304)
    body = (
        struct.pack("!H", 0x0303)
        + b"\x33" * 32
        + b"\x00"
        + struct.pack("!HB", cipher, 0)
        + struct.pack("!H", len(ext))
        + ext
    )
    hs = struct.pack("!B", 0x02) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def generate_heavy_corpus(
    output_dir: Path,
    *,
    total_packets: int = 20000,
    seed: int = 2026,
) -> dict[str, object]:
    """Generate labeled wire PCAP, ground-truth JSONL, and overlapping Suricata EVE JSON."""
    rng = random.Random(seed)
    output_dir.mkdir(parents=True, exist_ok=True)
    packets: list[tuple[float, bytes]] = []
    labels: list[dict[str, object]] = []
    eve_events: list[dict[str, object]] = []

    benign_target = max(100, int(total_packets * 0.72))
    attack_budget = max(60, total_packets - benign_target)
    per_class = max(10, attack_budget // 6)

    flow_seq = 0

    def add_record(
        epoch: float,
        frame: bytes,
        *,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        protocol: str,
        bytes_out: int,
        bytes_in: int | None,
        threat_class: str,
        is_threat: bool,
        syn: bool = False,
        query_name: str | None = None,
        record_type: str | None = None,
        tls_fingerprint: str | None = None,
        tls_version: str | None = None,
        tls_fingerprint_rare: bool = False,
        packet_sizes: list[int] | None = None,
    ) -> None:
        nonlocal flow_seq
        flow_seq += 1
        packets.append((epoch, frame))
        rec: dict[str, object] = {
            "timestamp": _iso(epoch),
            "flow_id": f"heavy-{flow_seq:06d}",
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "packets": 1,
            "bytes_out": bytes_out,
            "bytes_in": bytes_in,
            "direction": "outbound",
            "event_type": "dns" if query_name else "flow",
            "label": 1 if is_threat else 0,
            "threat_class": threat_class if is_threat else "benign",
        }
        if syn:
            rec["syn"] = True
            rec["tcp_flags"] = "SYN"
        if query_name:
            rec["query_name"] = query_name
            rec["record_type"] = record_type or "A"
        if tls_fingerprint:
            rec["tls_fingerprint"] = tls_fingerprint
            rec["tls_version"] = tls_version or "TLS1.3"
            rec["tls_fingerprint_rare"] = tls_fingerprint_rare
        if packet_sizes:
            rec["packet_sizes"] = packet_sizes
        labels.append(rec)

    # 1. Heavy benign background: HTTPS, single-source high-rate download (FP test!), DNS, QUIC
    benign_domains = ("www.example.com", "cdn.example.net", "api.example.org", "docs.example.com")
    for i in range(benign_target):
        t = BASE_EPOCH + (i / max(1, benign_target)) * 1200.0 + rng.uniform(-0.8, 0.8)
        mode = i % 10
        if mode in (0, 1, 2):
            # Normal HTTPS packet (including a 120+ pps single-source burst to test FP resistance)
            burst_t = BASE_EPOCH + 100.0 + (i % 150) * 0.006 if (1000 <= i < 1150) else t
            src = "198.51.100.50" if (1000 <= i < 1150) else f"198.51.100.{10 + (i % 20)}"
            dst = "203.0.113.200" if (1000 <= i < 1150) else f"203.0.113.{10 + (i % 10)}"
            frame = _tcp(src, dst, 50000 + (i % 100), 443, 0x10, b"\x00" * 120)
            add_record(
                burst_t, frame, src_ip=src, dst_ip=dst, src_port=50000 + (i % 100),
                dst_port=443, protocol="TCP", bytes_out=1350, bytes_in=900,
                threat_class="benign", is_threat=False, syn=False,
            )
        elif mode == 3:
            domain = benign_domains[i % len(benign_domains)]
            frame = _udp("198.51.100.12", "203.0.113.53", 53000 + (i % 50), 53, _dns_query(domain, 1))
            add_record(
                t, frame, src_ip="198.51.100.12", dst_ip="203.0.113.53",
                src_port=53000 + (i % 50), dst_port=53, protocol="UDP",
                bytes_out=72, bytes_in=140, threat_class="benign", is_threat=False,
                query_name=domain, record_type="A",
            )
        elif mode == 4:
            ch = _tls_client_hello("www.example.com", [0x1301, 0x1302, 0xC02F])
            frame = _tcp("198.51.100.15", "203.0.113.20", 52000 + (i % 50), 443, 0x18, ch)
            add_record(
                t, frame, src_ip="198.51.100.15", dst_ip="203.0.113.20",
                src_port=52000 + (i % 50), dst_port=443, protocol="TCP",
                bytes_out=517, bytes_in=1200, threat_class="benign", is_threat=False,
                tls_fingerprint="ja3-common-browser", tls_version="TLS1.3",
                packet_sizes=[517, 512, 518],
            )
        elif mode == 5:
            frame = _udp("198.51.100.16", "203.0.113.21", 54000, 443, _quic_initial())
            add_record(
                t, frame, src_ip="198.51.100.16", dst_ip="203.0.113.21",
                src_port=54000, dst_port=443, protocol="UDP",
                bytes_out=1200, bytes_in=1200, threat_class="benign", is_threat=False,
                tls_fingerprint="quic-v1-dcid8", tls_version="QUICv1",
            )
        else:
            src = f"198.51.100.{20 + (i % 15)}"
            dst = f"203.0.113.{30 + (i % 8)}"
            frame = _tcp(src, dst, 49152 + (i % 200), 443, 0x10, b"\x00" * 64)
            add_record(
                t, frame, src_ip=src, dst_ip=dst, src_port=49152 + (i % 200),
                dst_port=443, protocol="TCP", bytes_out=600, bytes_in=550,
                threat_class="benign", is_threat=False,
            )

    # 2. Attack class A: Spoofed SYN flood + UDP NTP reflection/amplification (2 waves)
    for i in range(per_class):
        wave = 0 if i < (per_class * 7) // 10 else 1
        t = BASE_EPOCH + (150.0 if wave == 0 else 950.0) + (i % max(1, per_class)) * 0.005
        if i % 4 == 0:
            src = f"192.0.2.{(i % 60) + 10}"
            dst = "203.0.113.250"
            frame = _udp(src, dst, 123, 51000 + (i % 100), b"\x00" * 400)
            add_record(
                t, frame, src_ip=src, dst_ip=dst, src_port=123,
                dst_port=51000 + (i % 100), protocol="UDP", bytes_out=18000, bytes_in=200,
                threat_class="ddos", is_threat=True, syn=False,
            )
            continue
        src = f"192.0.2.{(i % 220) + 1}"
        dst = "203.0.113.250"
        frame = _tcp(src, dst, 30000 + (i % 30000), 80, 0x02)
        add_record(
            t, frame, src_ip=src, dst_ip=dst, src_port=30000 + (i % 30000),
            dst_port=80, protocol="TCP", bytes_out=60, bytes_in=0,
            threat_class="ddos", is_threat=True, syn=True,
        )
    eve_events.append({
        "timestamp": _iso(BASE_EPOCH + 200.5),
        "event_type": "alert",
        "src_ip": "192.0.2.2",
        "dest_ip": "203.0.113.250",
        "src_port": 30001,
        "dest_port": 80,
        "proto": "TCP",
        "alert": {
            "signature": "ET DOS Potential SYN Flood",
            "category": "Attempted Denial of Service",
            "severity": 1,
        },
    })

    # 3. Attack class B: Reconnaissance / port scan (2 waves: train + held-out val)
    for i in range(per_class):
        wave = 0 if i < (per_class * 7) // 10 else 1
        t = BASE_EPOCH + (250.0 if wave == 0 else 1000.0) + (i % max(1, per_class)) * 0.08
        src = "198.51.100.240"
        dst = f"203.0.113.{(i % 60) + 100}"
        dport = 20 + (i % 200)
        frame = _tcp(src, dst, 55555, dport, 0x02)
        add_record(
            t, frame, src_ip=src, dst_ip=dst, src_port=55555,
            dst_port=dport, protocol="TCP", bytes_out=60, bytes_in=0,
            threat_class="reconnaissance", is_threat=True, syn=True,
        )
    eve_events.append({
        "timestamp": _iso(BASE_EPOCH + 355.0),
        "event_type": "alert",
        "src_ip": "198.51.100.240",
        "dest_ip": "203.0.113.100",
        "src_port": 55555,
        "dest_port": 22,
        "proto": "TCP",
        "alert": {
            "signature": "ET SCAN Nmap TCP SYN Scan",
            "category": "Attempted Information Leak",
            "severity": 2,
        },
    })

    # 4. Attack class C: C2 beaconing (2 waves: train + held-out val)
    for i in range(per_class):
        wave = 0 if i < (per_class * 7) // 10 else 1
        local_i = i if wave == 0 else i - (per_class * 7) // 10
        t = BASE_EPOCH + (300.0 if wave == 0 else 1040.0) + local_i * 1.0 + rng.uniform(-0.02, 0.02)
        frame = _tcp("198.51.100.77", "203.0.113.99", 51000, 443, 0x18, b"\x00" * 40)
        add_record(
            t, frame, src_ip="198.51.100.77", dst_ip="203.0.113.99",
            src_port=51000, dst_port=443, protocol="TCP",
            bytes_out=220, bytes_in=180, threat_class="c2_beaconing", is_threat=True,
        )

    # 5. Attack class D: DGA / DNS tunneling (2 waves: train + held-out val)
    alphabet = "abcdefghijklmnopqrstuvwxyz0123456789"
    for i in range(per_class):
        wave = 0 if i < (per_class * 7) // 10 else 1
        local_i = i if wave == 0 else i - (per_class * 7) // 10
        t = BASE_EPOCH + (450.0 if wave == 0 else 1080.0) + local_i * 0.5
        label = "".join(rng.choice(alphabet) for _ in range(42))
        qname = f"{label}.x9k2.tunnel.example.net"
        frame = _udp("198.51.100.88", "203.0.113.53", 53500 + (i % 40), 53, _dns_query(qname, 16))
        add_record(
            t, frame, src_ip="198.51.100.88", dst_ip="203.0.113.53",
            src_port=53500 + (i % 40), dst_port=53, protocol="UDP",
            bytes_out=190, bytes_in=420, threat_class="dga_dns_tunnelling",
            is_threat=True, query_name=qname, record_type="TXT",
        )
    eve_events.append({
        "timestamp": _iso(BASE_EPOCH + 652.0),
        "event_type": "alert",
        "src_ip": "198.51.100.88",
        "dest_ip": "203.0.113.53",
        "src_port": 53501,
        "dest_port": 53,
        "proto": "UDP",
        "alert": {
            "signature": "ET DNS Possible DNS Tunneling TXT Query",
            "category": "Potentially Bad Traffic",
            "severity": 1,
        },
    })

    # 6. Attack class E: Encrypted session anomaly (2 waves: train + held-out val)
    for i in range(per_class):
        wave = 0 if i < (per_class * 7) // 10 else 1
        local_i = i if wave == 0 else i - (per_class * 7) // 10
        t = BASE_EPOCH + (550.0 if wave == 0 else 1120.0) + local_i * 0.5
        if i % 2 == 0:
            ch = _tls_client_hello("c2-edge.example.org", [0xC02B, 0x002F])
            frame = _tcp("198.51.100.91", "203.0.113.191", 56000 + (i % 10), 443, 0x18, ch)
        else:
            sh = _tls_server_hello(0xC02B)
            frame = _tcp("203.0.113.191", "198.51.100.91", 443, 56000 + (i % 10), 0x18, sh)
        add_record(
            t, frame, src_ip="198.51.100.91", dst_ip="203.0.113.191",
            src_port=56000 + (i % 10), dst_port=443, protocol="TCP",
            bytes_out=640, bytes_in=240, threat_class="encrypted_session_anomaly",
            is_threat=True, tls_fingerprint=f"ja3-rare-malware-{i % 3}",
            tls_version="TLS1.3", tls_fingerprint_rare=True, packet_sizes=[64, 1280, 72],
        )

    # 7. Attack class F: Asymmetric data exfiltration (2 waves: train + held-out val)
    for i in range(per_class):
        wave = 0 if i < (per_class * 7) // 10 else 1
        local_i = i if wave == 0 else i - (per_class * 7) // 10
        t = BASE_EPOCH + (650.0 if wave == 0 else 1160.0) + local_i * 0.5
        frame = _tcp("198.51.100.66", "203.0.113.210", 57000, 443, 0x18, b"\x00" * 240)
        add_record(
            t, frame, src_ip="198.51.100.66", dst_ip="203.0.113.210",
            src_port=57000, dst_port=443, protocol="TCP",
            bytes_out=450000, bytes_in=2500, threat_class="data_exfiltration", is_threat=True,
        )

    # Sort chronologically by timestamp for true streaming evaluation
    paired = sorted(zip(packets, labels), key=lambda pair: pair[0][0])
    packets = [p for p, _ in paired]
    labels = [l for _, l in paired]

    pcap_path = output_dir / "heavy_labeled.pcap"
    labels_path = output_dir / "ground_truth_labels.jsonl"
    eve_path = output_dir / "heavy_suricata_eve.json"

    _write_pcap(pcap_path, packets)
    labels_path.write_text("\n".join(json.dumps(r) for r in labels) + "\n", encoding="utf-8")
    eve_path.write_text("\n".join(json.dumps(e) for e in eve_events) + "\n", encoding="utf-8")

    return {
        "pcap_path": str(pcap_path),
        "labels_path": str(labels_path),
        "suricata_eve_path": str(eve_path),
        "total_packets": len(packets),
        "benign_events": sum(1 for r in labels if r["label"] == 0),
        "threat_events": sum(1 for r in labels if r["label"] == 1),
        "suricata_alerts": len(eve_events),
        "production_accuracy_claim": False,
        "disclosure": "Synthetic labeled wire-format heavy corpus (RFC 5737 ranges); not live production traffic.",
    }


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Generate labeled production-heavy wire-format PCAP corpus.")
    parser.add_argument("--output-dir", default="var/corpus", help="Output directory")
    parser.add_argument("--packets", type=int, default=20000, help="Approximate total packets to generate")
    parser.add_argument("--seed", type=int, default=2026)
    args = parser.parse_args(argv)
    summary = generate_heavy_corpus(Path(args.output_dir), total_packets=max(200, args.packets), seed=args.seed)
    print(json.dumps(summary, indent=2))


if __name__ == "__main__":
    main()
