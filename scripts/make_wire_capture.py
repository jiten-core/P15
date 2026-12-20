"""Generate a wire-format PCAP demo capture (Ethernet/IP/TCP/UDP bytes).

The packets are genuine wire-format frames — the same bytes Wireshark,
tcpdump, or a mirrored SPAN port would produce — assembled with struct so the
passive adapters can be exercised end to end without capture privileges or
a live network. Addresses use RFC 5737 documentation ranges, mirroring the
repo fixture convention. DiodeGuard itself only reads the resulting file
passively; this generator never sends anything.

Usage: python scripts/make_wire_capture.py [--output data/wire_demo.pcap] [--extra-packets N]
"""

from __future__ import annotations

import argparse
import ipaddress
import struct
from pathlib import Path

BASE_EPOCH = 1797674400  # 2026-12-19T10:00:00Z


def _ethernet(payload: bytes) -> bytes:
    return bytes.fromhex("001122334455") + bytes.fromhex("66778899aabb") + struct.pack("!H", 0x0800) + payload


def _ipv4(src: str, dst: str, proto: int, payload: bytes) -> bytes:
    header = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, 20 + len(payload), 0, 0, 64, proto, 0,
        ipaddress.IPv4Address(src).packed,
        ipaddress.IPv4Address(dst).packed,
    )
    return _ethernet(header + payload)


def _tcp(src: str, dst: str, sport: int, dport: int, flags: int, payload: bytes = b"") -> bytes:
    header = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, (5 << 4), flags, 65535, 0, 0)
    return _ipv4(src, dst, 6, header + payload)


def _udp(src: str, dst: str, sport: int, dport: int, payload: bytes) -> bytes:
    header = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0)
    return _ipv4(src, dst, 17, header + payload)


def _dns_query(name: str, qtype: int = 1) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split(".") if part)
    return struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + labels + b"\x00" + struct.pack("!HH", qtype, 1)


def _tls_client_hello(sni: str, ciphers: list[int]) -> bytes:
    def ext(etype: int, data: bytes) -> bytes:
        return struct.pack("!HH", etype, len(data)) + data

    host = sni.encode()
    sni_data = struct.pack("!H", len(host) + 3) + bytes([0]) + struct.pack("!H", len(host)) + host
    versions = bytes([4]) + struct.pack("!HH", 0x0304, 0x0303)
    groups = struct.pack("!H", 6) + struct.pack("!HHH", 29, 23, 24)
    sigalgs = struct.pack("!H", 4) + struct.pack("!HH", 0x0403, 0x0804)
    alpn_name = b"h2"
    alpn_data = struct.pack("!H", len(alpn_name) + 1) + bytes([len(alpn_name)]) + alpn_name
    extensions = (
        ext(0x0000, sni_data)
        + ext(0x002B, versions)
        + ext(0x000A, groups)
        + ext(0x000D, sigalgs)
        + ext(0x0010, alpn_data)
    )
    cipher_bytes = b"".join(struct.pack("!H", c) for c in ciphers)
    handshake = (
        b"\x01\x00\x00\x00"  # type + length patched below
        + struct.pack("!H", 0x0303)
        + bytes(range(32))
        + b"\x00"
        + struct.pack("!H", len(cipher_bytes)) + cipher_bytes
        + b"\x01\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = handshake[:1] + (len(handshake) - 4).to_bytes(3, "big") + handshake[4:]
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    return record


def _quic_initial() -> bytes:
    return (
        bytes([0xC0])
        + (1).to_bytes(4, "big")
        + bytes([8]) + b"\xaa" * 8
        + bytes([4]) + b"\xbb" * 4
        + b"\x00\x40" + b"\x00" * 32
    )


def build_frames(extra_packets: int = 0) -> list[tuple[int, int, bytes]]:
    frames: list[tuple[int, int, bytes]] = []
    t = BASE_EPOCH
    # Normal DNS + a long, high-entropy TXT query (tunnelling-shaped).
    frames.append((t, 0, _udp("198.51.100.10", "203.0.113.53", 53100, 53, _dns_query("www.example.com", 1))))
    frames.append((t + 1, 0, _udp("198.51.100.10", "203.0.113.53", 53101, 53,
                                    _dns_query("a8f3k9d2x7q4w1e6r5t8y3u2i9o0p4s6d7f8g9h0j1k2l3.example.net", 16))))
    # TLS ClientHello sessions (metadata only; SNI + JA3-style fingerprint).
    hello_a = _tls_client_hello("telemetry.example.net", [0x1301, 0x1302, 0xC02F, 0xCCA9])
    hello_b = _tls_client_hello("cdn.example.net", [0x1301, 0x1303, 0xC02B])
    frames.append((t + 2, 0, _tcp("198.51.100.20", "203.0.113.80", 49100, 443, 0x18, hello_a)))
    frames.append((t + 3, 0, _tcp("198.51.100.21", "203.0.113.81", 49101, 443, 0x18, hello_b)))
    # QUIC Initial over UDP/443 (long-header metadata only).
    frames.append((t + 4, 0, _udp("198.51.100.22", "203.0.113.82", 49152, 443, _quic_initial())))
    # Beacon-shaped repeated SYNs to one destination every 10 seconds.
    for i in range(5):
        frames.append((t + 10 + i * 10, 0, _tcp("198.51.100.30", "203.0.113.90", 40000 + i, 4444, 0x02)))
    # SYN flood burst: 40 SYNs from distinct sources inside one second.
    for i in range(40):
        frames.append((t + 70, i * 1000, _tcp(f"198.51.100.{100 + i}", "203.0.113.100", 30000 + i, 443, 0x02)))
    # Sustained outbound UDP volume to one destination (exfil-shaped).
    for i in range(20):
        frames.append((t + 80 + i, 0, _udp("198.51.100.40", "203.0.113.200", 52000 + i, 9999, b"\x5a" * 200)))
    # Ordinary TCP data packet so the explorer has a plain flow row.
    frames.append((t + 120, 0, _tcp("198.51.100.50", "203.0.113.60", 48000, 80, 0x18, b"GET / HTTP/1.1\r\nHost: example.com\r\n\r\n")))
    # Optional volume: benign UDP request/response-shaped packets, 1/sec.
    for i in range(max(0, int(extra_packets))):
        frames.append((
            t + 200 + i, 0,
            _udp("198.51.100.70", "203.0.113.53", 54000 + (i % 500), 53,
                 _dns_query("telemetry.example.com", 1)),
        ))
    frames.sort(key=lambda item: (item[0], item[1]))
    return frames


def write_pcap(path: Path, frames: list[tuple[int, int, bytes]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("wb") as handle:
        handle.write(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 262144, 1))
        for ts_sec, ts_usec, frame in frames:
            handle.write(struct.pack("<IIII", ts_sec, ts_usec, len(frame), len(frame)))
            handle.write(frame)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", default="data/wire_demo.pcap")
    parser.add_argument(
        "--extra-packets", type=int, default=0,
        help="append N benign DNS packets (1/sec) to demo larger volumes; "
             "the dashboard caps replay display at 5,000 events",
    )
    args = parser.parse_args()
    frames = build_frames(extra_packets=args.extra_packets)
    output = Path(args.output)
    write_pcap(output, frames)
    print(f"wrote {output} ({len(frames)} packets, {output.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
