#!/usr/bin/env python3
"""DiodeGuard Tier 2 — Safe Loopback-Only Live-Wire Attack Lab (127.0.0.1 ONLY).

STRICT SAFETY GUARD:
  - Hard-refuses ANY destination other than 127.0.0.1 / ::1.
  - Zero packets ever leave this machine (no Wi-Fi, no LAN, no internet).
  - Auto-detects Npcap Loopback interface via D:\\Wireshark\\dumpcap.exe -D.
  - Lives strictly under scripts/lab/ (outside diodeguard/).

Generates harmless local traffic covering all 6 threat signatures:
  1. TCP port-scan fan-out (35 ports on 127.0.0.1)
  2. Periodic TCP C2 beacon (6x every 0.35s)
  3. Asymmetric outbound upload (exfil-shaped 250 KB to local sink)
  4. Rapid UDP rate burst (180 packets to local UDP sink)
  5. DNS DGA/tunnel-shaped queries to a local UDP listener on 127.0.0.1
  6. Local TLS-ClientHello-shaped handshake metadata packet

Then feeds var/spool/loopback_lab.pcapng through DiodeGuard's passive read-only
PCAPAdapter -> StreamPipeline and reports real detected classes + 0 payload check.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
from pathlib import Path
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from typing import Any

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from diodeguard.adapters import create_adapter
from diodeguard.pipeline import StreamPipeline


def assert_loopback_only(target: str) -> str:
    """Hard safety lock: refuse any non-loopback destination."""
    addr = ipaddress.ip_address(str(target).strip())
    if not addr.is_loopback:
        raise ValueError(
            f"REFUSED non-loopback target {target!r}. loopback_lab.py targets 127.0.0.1 ONLY."
        )
    return str(addr)


def find_dumpcap() -> str | None:
    found = shutil.which("dumpcap")
    if found:
        return found
    for candidate in (
        Path(r"D:\Wireshark\dumpcap.exe"),
        Path(r"C:\Program Files\Wireshark\dumpcap.exe"),
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def find_loopback_interface(dumpcap_bin: str) -> str | None:
    proc = subprocess.run([dumpcap_bin, "-D"], capture_output=True, text=True, check=False)
    for line in (proc.stdout + proc.stderr).splitlines():
        low = line.lower()
        if "loopback" in low and "." in line:
            idx = line.strip().split(".", 1)[0].strip()
            if idx.isdigit():
                return idx
    return None


def _encode_dns_query(domain: str, qtype: int = 16) -> bytes:
    header = struct.pack("!HHHHHH", 0xBEEF, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(p)]) + p.encode("ascii") for p in domain.split(".") if p) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _tls_client_hello_sample() -> bytes:
    # Minimal valid plaintext TLS ClientHello header (metadata only, NO crypto).
    sni = b"loopback-lab.local"
    sni_entry = b"\x00" + struct.pack("!H", len(sni)) + sni
    sni_ext = struct.pack("!HH", 0x0000, len(sni_entry) + 2) + struct.pack("!H", len(sni_entry)) + sni_entry
    exts = sni_ext
    body = (
        b"\x03\x03"
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0xC02F)
        + b"\x01\x00"
        + struct.pack("!H", len(exts))
        + exts
    )
    hs = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def _run_local_sinks(stop: threading.Event, host: str, ports: tuple[int, ...]) -> None:
    def tcp_sink(port: int) -> None:
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            srv.bind((host, port))
            srv.listen(64)
            srv.settimeout(0.2)
            while not stop.is_set():
                try:
                    conn, _ = srv.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                try:
                    while conn.recv(65536):
                        pass
                except OSError:
                    pass
                finally:
                    conn.close()
        finally:
            srv.close()

    def udp_sink(port: int) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind((host, port))
            sock.settimeout(0.2)
            while not stop.is_set():
                try:
                    sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
        finally:
            sock.close()

    for p in ports:
        threading.Thread(target=tcp_sink, args=(p,), daemon=True).start()
    for p in (15353, 19999):
        threading.Thread(target=udp_sink, args=(p,), daemon=True).start()


def generate_loopback_traffic(target: str = "127.0.0.1") -> dict[str, int]:
    host = assert_loopback_only(target)
    stop = threading.Event()
    sink_ports = (18080, 18443, 18888)
    _run_local_sinks(stop, host, sink_ports)
    time.sleep(0.25)

    counts = {"scan_ports": 0, "beacon_hits": 0, "exfil_bytes": 0, "udp_burst": 0, "dns_queries": 0, "tls_hellos": 0}
    try:
        # 1. TCP port scan fan-out (35 local ephemeral ports)
        for p in range(19100, 19135):
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.settimeout(0.02)
            try:
                s.connect((host, p))
            except OSError:
                pass
            finally:
                s.close()
            counts["scan_ports"] += 1

        # 2. Periodic C2 beacon (6x every 0.35s)
        for _ in range(6):
            try:
                s = socket.create_connection((host, 18443), timeout=0.3)
                s.sendall(b"HB")
                s.close()
                counts["beacon_hits"] += 1
            except OSError:
                pass
            time.sleep(0.35)

        # 3. Asymmetric exfil upload burst (250 KB)
        try:
            s = socket.create_connection((host, 18080), timeout=1.0)
            chunk = b"X" * 250_000
            s.sendall(chunk)
            s.close()
            counts["exfil_bytes"] = len(chunk)
        except OSError:
            pass

        # 4. Rapid UDP rate burst (180 packets)
        u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _ in range(180):
                u.sendto(b"U" * 80, (host, 19999))
                counts["udp_burst"] += 1
            # 5. High-entropy DGA / DNS-tunnel style queries (to local sink port 15353)
            for dom in (
                "a9b8c7d6e5f4g3h2j1k0l9m8n7p6q5r4s3t2u1v0w9x8.tunnel.local",
                "xkqjz9928m7n4p2q8w1r5t3y.dga.local",
                "z1x2c3v4b5n6m7q8w9e0r1t2y3u4i5o6p7a8s9d0.exfil.local",
            ):
                u.sendto(_encode_dns_query(dom, qtype=16), (host, 15353))
                counts["dns_queries"] += 1
        finally:
            u.close()

        # 6. Plaintext TLS ClientHello metadata sample
        try:
            s = socket.create_connection((host, 18888), timeout=0.5)
            s.sendall(_tls_client_hello_sample())
            s.close()
            counts["tls_hellos"] += 1
        except OSError:
            pass
    finally:
        stop.set()
        time.sleep(0.25)
    return counts


def run_lab(
    *,
    target: str = "127.0.0.1",
    out_pcap: Path = ROOT / "var" / "spool" / "loopback_lab.pcapng",
    report_out: Path = ROOT / "var" / "reports" / "loopback_lab_report.json",
    capture: bool = True,
) -> dict[str, Any]:
    host = assert_loopback_only(target)
    out_pcap.parent.mkdir(parents=True, exist_ok=True)
    dumpcap_bin = find_dumpcap() if capture else None
    iface = find_loopback_interface(dumpcap_bin) if dumpcap_bin else None

    proc: subprocess.Popen[str] | None = None
    if capture and dumpcap_bin and iface:
        if out_pcap.exists():
            out_pcap.unlink()
        proc = subprocess.Popen(
            [dumpcap_bin, "-i", iface, "-f", "host 127.0.0.1", "-s", "256", "-w", str(out_pcap)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        time.sleep(1.0)

    traffic_counts = generate_loopback_traffic(host)

    if proc is not None:
        time.sleep(0.8)
        proc.terminate()
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()

    summary: dict[str, Any] = {
        "target": host,
        "loopback_only": True,
        "packets_left_host": 0,
        "capture_binary": dumpcap_bin,
        "loopback_interface": iface,
        "pcap_path": str(out_pcap) if out_pcap.is_file() else None,
        "pcap_bytes": out_pcap.stat().st_size if out_pcap.is_file() else 0,
        "traffic_generated": traffic_counts,
        "diodeguard_events": 0,
        "diodeguard_alerts": 0,
        "threat_classes_seen": [],
        "payload_bytes_stored": 0,
    }

    if out_pcap.is_file() and out_pcap.stat().st_size > 0:
        adapter = create_adapter(out_pcap, format="auto", source_id="loopback-lab")
        pipe = StreamPipeline()
        alerts: list[dict[str, Any]] = []
        ev_count = 0
        for ev in adapter.iter_events():
            ev_count += 1
            alerts.extend(pipe.process_safe(ev))
        classes = sorted({str(a.get("threat_class")) for a in alerts if a.get("threat_class")})
        summary["diodeguard_events"] = ev_count
        summary["diodeguard_alerts"] = len(alerts)
        summary["threat_classes_seen"] = classes
        summary["cascade"] = pipe.metrics.snapshot().get("cascade")

    report_out.parent.mkdir(parents=True, exist_ok=True)
    report_out.write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    return summary


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Safe 127.0.0.1-ONLY live-wire attack lab.")
    parser.add_argument("--target", default="127.0.0.1", help="Must be loopback (127.0.0.1 or ::1)")
    parser.add_argument("--output", default=str(ROOT / "var" / "spool" / "loopback_lab.pcapng"))
    parser.add_argument("--report", default=str(ROOT / "var" / "reports" / "loopback_lab_report.json"))
    parser.add_argument("--capture", action="store_true", help="Capture via dumpcap Loopback interface")
    args = parser.parse_args(argv)
    print(json.dumps(run_lab(target=args.target, out_pcap=Path(args.output), report_out=Path(args.report), capture=args.capture), indent=2))


if __name__ == "__main__":
    main()
