from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import ipaddress
from pathlib import Path
import struct
from typing import Any, Iterator

from .base import AdapterError, InputAdapter

PCAP_MAGIC = {
    b"\xd4\xc3\xb2\xa1": ("<", False),
    b"\xa1\xb2\xc3\xd4": (">", False),
    b"\x4d\x3c\xb2\xa1": ("<", True),
    b"\xa1\xb2\x3c\x4d": (">", True),
}

DNS_TYPES = {
    1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX",
    16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY",
}

TLS_VERSIONS = {
    0x0300: "SSL3.0", 0x0301: "TLS1.0", 0x0302: "TLS1.1",
    0x0303: "TLS1.2", 0x0304: "TLS1.3",
}

TCP_FLAG_NAMES = ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
                  (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR"))


def _is_grease(value: int) -> bool:
    return (value & 0x0f0f) == 0x0a0a and (value >> 8) == (value & 0xff)


def _read_u16(data: bytes, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 2], "big")


def _parse_dns_question(payload: bytes) -> dict[str, Any] | None:
    if len(payload) < 12:
        return None
    flags = _read_u16(payload, 2)
    if flags & 0x8000:  # response packet, not a query
        return None
    qdcount = _read_u16(payload, 4)
    if qdcount < 1:
        return None
    offset = 12
    labels: list[str] = []
    for _ in range(64):
        if offset >= len(payload):
            return None
        length = payload[offset]
        offset += 1
        if length == 0:
            break
        if length & 0xC0:
            return None
        if offset + length > len(payload):
            return None
        labels.append(payload[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    else:
        return None
    if not labels or offset + 4 > len(payload):
        return None
    qtype = _read_u16(payload, offset)
    return {
        "query_name": ".".join(labels),
        "record_type": DNS_TYPES.get(qtype, str(qtype)),
    }


def _parse_tls_client_hello(payload: bytes) -> dict[str, Any] | None:
    """Extract JA3-style metadata from a TLS ClientHello without decryption."""
    if len(payload) < 9 or payload[0] != 0x16:
        return None
    record_length = _read_u16(payload, 3)
    handshake = payload[5:5 + record_length]
    if len(handshake) < 4 or handshake[0] != 0x01:
        return None
    cursor = 4
    if cursor + 34 > len(handshake):
        return None
    legacy_version = _read_u16(handshake, cursor)
    cursor += 2 + 32
    if cursor >= len(handshake):
        return None
    session_len = handshake[cursor]
    cursor += 1 + session_len
    if cursor + 2 > len(handshake):
        return None
    cipher_len = _read_u16(handshake, cursor)
    cursor += 2
    if cursor + cipher_len > len(handshake):
        return None
    ciphers = [
        _read_u16(handshake, cursor + i)
        for i in range(0, cipher_len - (cipher_len % 2), 2)
    ]
    cursor += cipher_len
    if cursor >= len(handshake):
        return None
    compression_len = handshake[cursor]
    cursor += 1 + compression_len
    extensions: list[int] = []
    curves: list[int] = []
    formats: list[int] = []
    sni: str | None = None
    supported_versions: list[int] = []
    if cursor + 2 <= len(handshake):
        ext_total = _read_u16(handshake, cursor)
        cursor += 2
        end = min(len(handshake), cursor + ext_total)
        while cursor + 4 <= end:
            ext_type = _read_u16(handshake, cursor)
            ext_len = _read_u16(handshake, cursor + 2)
            cursor += 4
            ext_data = handshake[cursor:cursor + ext_len]
            cursor += ext_len
            extensions.append(ext_type)
            if ext_type == 0x0000 and len(ext_data) >= 5 and sni is None:  # server_name
                try:
                    name_len = _read_u16(ext_data, 3)
                    sni = ext_data[5:5 + name_len].decode("ascii", errors="replace")
                except Exception:
                    pass
            elif ext_type == 0x002b and len(ext_data) >= 3:  # supported_versions
                size = ext_data[0]
                supported_versions = [
                    _read_u16(ext_data, 1 + i)
                    for i in range(0, min(size, len(ext_data) - 1) - (min(size, len(ext_data) - 1) % 2), 2)
                ]
            elif ext_type == 0x000a and len(ext_data) >= 2:  # supported_groups
                size = _read_u16(ext_data, 0)
                body = ext_data[2:2 + size]
                curves = [_read_u16(body, i) for i in range(0, len(body) - (len(body) % 2), 2)]
            elif ext_type == 0x000b and len(ext_data) >= 1:  # ec_point_formats
                size = ext_data[0]
                formats = list(ext_data[1:1 + size])
        version = max(supported_versions) if supported_versions else legacy_version
        ciphers = [c for c in ciphers if not _is_grease(c)]
        extensions = [e for e in extensions if not _is_grease(e)]
        curves = [c for c in curves if not _is_grease(c)]
        ja3 = ",".join((
            str(legacy_version),
            "-".join(str(c) for c in ciphers),
            "-".join(str(e) for e in extensions),
            "-".join(str(c) for c in curves),
            "-".join(str(f) for f in formats),
        ))
        try:
            digest = hashlib.md5(ja3.encode("ascii"), usedforsecurity=False).hexdigest()
        except TypeError:
            digest = hashlib.md5(ja3.encode("ascii")).hexdigest()
        return {
            "tls_fingerprint": f"ja3-{digest}",
            "tls_version": TLS_VERSIONS.get(version, f"0x{version:04x}"),
            "tls_sni": sni,
        }
    return None


def _parse_transport(protocol: int, payload: bytes) -> dict[str, Any]:
    result: dict[str, Any] = {
        "src_port": None, "dst_port": None, "tcp_flags": None,
        "syn": None, "app_payload": b"", "transport_protocol": None,
    }
    if protocol == 6 and len(payload) >= 20:
        src_port, dst_port = struct.unpack("!HH", payload[:4])
        data_offset = (payload[12] >> 4) * 4
        if data_offset < 20 or data_offset > len(payload):
            data_offset = 20
        flags = payload[13]
        result.update({
            "src_port": src_port,
            "dst_port": dst_port,
            "transport_protocol": "TCP",
            "tcp_flags": "|".join(name for mask, name in TCP_FLAG_NAMES if flags & mask),
            "syn": bool(flags & 0x02),
            "app_payload": payload[data_offset:],
            "flags_raw": flags,
        })
    elif protocol == 17 and len(payload) >= 8:
        src_port, dst_port, udp_len = struct.unpack("!HHH", payload[:6])
        body = payload[8:max(8, min(len(payload), udp_len))] if udp_len >= 8 else payload[8:]
        result.update({
            "src_port": src_port,
            "dst_port": dst_port,
            "transport_protocol": "UDP",
            "app_payload": body,
        })
    return result


def _parse_frame(frame: bytes, linktype: int) -> dict[str, Any] | None:
    offset = 0
    ethertype = None
    if linktype == 1:  # Ethernet
        if len(frame) < 14:
            return None
        ethertype = struct.unpack("!H", frame[12:14])[0]
        offset = 14
        while ethertype in (0x8100, 0x88A8) and len(frame) >= offset + 4:
            ethertype = struct.unpack("!H", frame[offset + 2:offset + 4])[0]
            offset += 4
    elif linktype == 101:  # Raw IP
        if not frame:
            return None
        version = frame[0] >> 4
        ethertype = 0x0800 if version == 4 else 0x86DD if version == 6 else None
        offset = 0
    elif linktype == 113:  # Linux cooked capture
        if len(frame) < 16:
            return None
        ethertype = struct.unpack("!H", frame[14:16])[0]
        offset = 16
    else:
        return None

    if ethertype == 0x0800:  # IPv4
        if len(frame) < offset + 20:
            return None
        ip = frame[offset:]
        ihl = (ip[0] & 0x0F) * 4
        if ihl < 20 or len(ip) < ihl:
            return None
        total_length = struct.unpack("!H", ip[2:4])[0]
        if total_length < ihl:
            return None
        end = min(len(ip), total_length)
        protocol = ip[9]
        src_ip = str(ipaddress.IPv4Address(ip[12:16]))
        dst_ip = str(ipaddress.IPv4Address(ip[16:20]))
        ip_payload = ip[ihl:end]
        packet_length = total_length
    elif ethertype == 0x86DD:  # IPv6
        if len(frame) < offset + 40:
            return None
        ip6 = frame[offset:]
        payload_length = struct.unpack("!H", ip6[4:6])[0]
        next_header = ip6[6]
        src_ip = str(ipaddress.IPv6Address(ip6[8:24]))
        dst_ip = str(ipaddress.IPv6Address(ip6[24:40]))
        cursor = 40
        end = min(len(ip6), 40 + payload_length) if payload_length else len(ip6)
        while next_header in (0, 43, 60, 44, 51) and cursor + 8 <= end:
            current_header = next_header
            next_header = ip6[cursor]
            if current_header == 44:
                ext_len = 8
            elif current_header == 51:
                ext_len = (ip6[cursor + 1] + 2) * 4
            else:
                ext_len = (ip6[cursor + 1] + 1) * 8
            cursor += max(8, ext_len)
        protocol = next_header
        ip_payload = ip6[cursor:end]
        packet_length = 40 + payload_length
    else:
        return None

    transport = _parse_transport(protocol, ip_payload)
    event: dict[str, Any] = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": transport["src_port"],
        "dst_port": transport["dst_port"],
        "protocol": transport["transport_protocol"],
        "packets": 1,
        "bytes_out": packet_length,
        "bytes_in": None,
        "direction": "observed",
        "tcp_flags": transport["tcp_flags"],
        "syn": transport["syn"],
        "event_type": "flow",
    }
    app_payload = transport["app_payload"]
    src_port, dst_port = transport["src_port"], transport["dst_port"]

    if dst_port == 53 or src_port == 53:
        dns_payload = app_payload
        if transport["transport_protocol"] == "TCP" and len(dns_payload) >= 2:
            dns_payload = dns_payload[2:]
        dns_info = _parse_dns_question(dns_payload)
        if dns_info:
            event.update(dns_info)
            event["event_type"] = "dns"
    elif transport["transport_protocol"] == "TCP" and app_payload:
        tls_info = _parse_tls_client_hello(app_payload)
        if tls_info:
            event.update(tls_info)
    return event


class PCAPAdapter(InputAdapter):
    """Passive classic-PCAP metadata adapter.

    Parses Ethernet/raw-IP/Linux-cooked frames, IPv4/IPv6, TCP/UDP headers,
    DNS question metadata, and TLS ClientHello handshake metadata for a
    JA3-style fingerprint. It never decrypts payloads or opens sockets.
    """

    mode = "replay"

    def __init__(self, path: str | Path, *, source_id: str = "pcap-replay"):
        super().__init__(source_id=source_id)
        self.path = Path(path)
        self.packets_read = 0
        self.events_emitted = 0

    def iter_events(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            raise AdapterError(f"PCAP file does not exist: {self.path}")
        with self.path.open("rb") as handle:
            header = handle.read(24)
            if len(header) < 24:
                raise AdapterError("truncated PCAP global header")
            magic = header[:4]
            if magic not in PCAP_MAGIC:
                if magic == b"\x0a\x0d\x0d\x0a":
                    raise AdapterError("pcapng is not supported; convert to classic PCAP or supply normalized metadata")
                raise AdapterError(f"unrecognized PCAP magic: {magic!r}")
            endian, nanosecond = PCAP_MAGIC[magic]
            version_major, version_minor, _zone, _sigfigs, _snaplen, network = struct.unpack(
                endian + "HHIIII", header[4:24]
            )
            if version_major != 2:
                raise AdapterError(f"unsupported PCAP version {version_major}.{version_minor}")
            while True:
                record_header = handle.read(16)
                if not record_header:
                    break
                if len(record_header) < 16:
                    self.parse_errors += 1
                    break
                ts_sec, ts_frac, incl_len, _orig_len = struct.unpack(endian + "IIII", record_header)
                frame = handle.read(incl_len)
                if len(frame) < incl_len:
                    self.parse_errors += 1
                    break
                self.packets_read += 1
                self._packet_index = self.packets_read
                try:
                    event = _parse_frame(frame, network)
                except Exception:
                    event = None
                if not event:
                    self.parse_errors += 1
                    continue
                seconds = ts_sec + (ts_frac / 1_000_000_000 if nanosecond else ts_frac / 1_000_000)
                timestamp = datetime.fromtimestamp(seconds, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
                event["timestamp"] = timestamp
                event["flow_id"] = f"pcap-{self.packets_read:06d}"
                event["source_id"] = self.source_id
                self.events_emitted += 1
                yield event
