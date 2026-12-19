from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import struct
from typing import Any, Iterator

from .base import AdapterError, InputAdapter

PROTOCOL_NAMES = {1: "ICMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 132: "SCTP"}
V5_HEADER = struct.Struct("!HHIIIIBBH")
V5_RECORD = struct.Struct("!IIIHHIIIIHHBBBBHHBBH")
V9_HEADER = struct.Struct("!HHIIII")


class NetFlowVersionError(AdapterError):
    """Raised for flow export versions that require a different adapter."""


def _format_epoch(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _tcp_flag_text(tcp_flags: int) -> str | None:
    flags = []
    for mask, name in ((0x01, "FIN"), (0x02, "SYN"), (0x04, "RST"), (0x08, "PSH"),
                       (0x10, "ACK"), (0x20, "URG"), (0x40, "ECE"), (0x80, "CWR")):
        if tcp_flags & mask:
            flags.append(name)
    return "|".join(flags) if flags else None


def _decode_v5_record(record: tuple[Any, ...], *, export_epoch: float, uptime_ms: int,
                      sequence: int, index: int, source_id: str) -> dict[str, Any]:
    (src_raw, dst_raw, _next_hop, _input, _output, packets, octets, first_ms, last_ms,
     src_port, dst_port, _pad1, tcp_flags, protocol, _tos, _src_as, _dst_as,
     _src_mask, _dst_mask, _pad2) = record
    src_ip = str(ipaddress.IPv4Address(src_raw))
    dst_ip = str(ipaddress.IPv4Address(dst_raw))
    duration_ms = float((last_ms - first_ms) & 0xFFFFFFFF)
    # Flow timestamps are relative to exporter uptime; approximate capture time
    # from export time and the offset of the flow end within that uptime.
    end_offset_ms = max(0, uptime_ms - last_ms) if last_ms <= uptime_ms else 0
    event_epoch = export_epoch - end_offset_ms / 1000.0
    timestamp = _format_epoch(event_epoch)
    return {
        "timestamp": timestamp,
        "flow_id": f"nf5-{sequence}-{index}",
        "source_id": source_id,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": PROTOCOL_NAMES.get(protocol, str(protocol)),
        "packets": packets,
        "bytes_out": octets,
        "bytes_in": None,
        "duration_ms": duration_ms,
        "direction": "observed",
        "tcp_flags": _tcp_flag_text(tcp_flags) if protocol == 6 else None,
        "syn": bool(tcp_flags & 0x02) if protocol == 6 else None,
        "event_type": "flow",
    }


def parse_netflow_v5(data: bytes, *, source_id: str = "netflow-v5") -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    offset = 0
    while offset + V5_HEADER.size <= len(data):
        (version, count, sys_uptime, unix_secs, unix_nsecs, sequence,
         _engine_type, _engine_id, _sampling) = V5_HEADER.unpack_from(data, offset)
        offset += V5_HEADER.size
        if version != 5:
            raise NetFlowVersionError(
                f"NetFlow version {version} is not supported by the v5 parser; "
                "use NetFlowAdapter for v5/v9 or IPFIXAdapter for IPFIX"
            )
        export_epoch = unix_secs + unix_nsecs / 1_000_000_000
        for index in range(count):
            if offset + V5_RECORD.size > len(data):
                raise AdapterError("truncated NetFlow v5 record")
            record = V5_RECORD.unpack_from(data, offset)
            offset += V5_RECORD.size
            events.append(_decode_v5_record(
                record,
                export_epoch=export_epoch,
                uptime_ms=sys_uptime,
                sequence=sequence,
                index=index,
                source_id=source_id,
            ))
    if offset != len(data) and len(data) - offset >= 4:
        # trailing bytes smaller than a record are tolerated; a clearly short
        # header is treated as truncation only when nothing was parsed.
        if not events and len(data) - offset < V5_HEADER.size:
            raise AdapterError("truncated NetFlow v5 header")
    return events


def _parse_v9_templates(payload: bytes) -> tuple[dict[int, list[tuple[int, int]]], int]:
    templates: dict[int, list[tuple[int, int]]] = {}
    records = 0
    pos = 0
    while pos + 4 <= len(payload):
        template_id, field_count = struct.unpack_from("!HH", payload, pos)
        pos += 4
        if field_count == 0 or field_count > 128 or pos + field_count * 4 > len(payload):
            break
        fields: list[tuple[int, int]] = []
        for _ in range(field_count):
            field_type, field_length = struct.unpack_from("!HH", payload, pos)
            pos += 4
            fields.append((field_type, field_length))
        templates[template_id] = fields
        records += 1
    return templates, records


def _parse_v9_options_templates(payload: bytes) -> int:
    records = 0
    pos = 0
    while pos + 6 <= len(payload):
        _template_id, scope_len, option_len = struct.unpack_from("!HHH", payload, pos)
        pos += 6
        total = scope_len + option_len
        if total > len(payload) - pos:
            break
        # scope_len/option_len count fields? In v9 they count number of fields
        # (each 4 bytes), while some exporters use byte lengths. Handle both
        # conservatively by validating against remaining bytes.
        if scope_len <= 64 and option_len <= 128 and pos + (scope_len + option_len) * 4 <= len(payload):
            pos += (scope_len + option_len) * 4
        elif pos + total <= len(payload):
            pos += total
        else:
            break
        records += 1
    return records


def _decode_v9_fields(
    fields: list[tuple[int, int]],
    chunk: bytes,
) -> dict[int, bytes]:
    values: dict[int, bytes] = {}
    pos = 0
    for field_type, field_length in fields:
        if pos + field_length > len(chunk):
            break
        values[field_type] = chunk[pos:pos + field_length]
        pos += field_length
    return values


def _uint(raw: bytes | None) -> int | None:
    if raw is None:
        return None
    return int.from_bytes(raw, "big", signed=False)


def _address(raw: bytes | None, version: int) -> str | None:
    if raw is None:
        return None
    try:
        if version == 4 and len(raw) == 4:
            return str(ipaddress.IPv4Address(raw))
        if version == 6 and len(raw) == 16:
            return str(ipaddress.IPv6Address(raw))
    except ValueError:
        return None
    return None


def _decode_v9_record(
    fields: list[tuple[int, int]],
    chunk: bytes,
    *,
    export_epoch: float,
    sys_uptime: int,
    sequence: int,
    index: int,
    source_id: str,
) -> dict[str, Any]:
    values = _decode_v9_fields(fields, chunk)
    src_ip = _address(values.get(8), 4) or _address(values.get(27), 6)
    dst_ip = _address(values.get(12), 4) or _address(values.get(28), 6)
    src_port = _uint(values.get(7))
    dst_port = _uint(values.get(11))
    protocol_num = _uint(values.get(4))
    protocol = PROTOCOL_NAMES.get(protocol_num, str(protocol_num)) if protocol_num is not None else None
    packets = _uint(values.get(2)) if 2 in values else _uint(values.get(24))
    bytes_out = _uint(values.get(1)) if 1 in values else _uint(values.get(23))
    tcp_flags = _uint(values.get(6))
    direction_num = _uint(values.get(61))
    direction = {0: "ingress", 1: "egress"}.get(direction_num, "observed")

    start_ms = _uint(values.get(152))
    end_ms = _uint(values.get(153))
    first_switched = _uint(values.get(22))
    last_switched = _uint(values.get(21))
    duration_ms: float | None = None
    event_epoch = export_epoch
    if start_ms is not None and end_ms is not None and end_ms >= start_ms:
        duration_ms = float(end_ms - start_ms)
        event_epoch = end_ms / 1000.0
    elif start_ms is not None:
        event_epoch = start_ms / 1000.0
    elif last_switched is not None:
        if first_switched is not None:
            duration_ms = float((last_switched - first_switched) & 0xFFFFFFFF)
        end_offset_ms = max(0, sys_uptime - last_switched) if last_switched <= sys_uptime else 0
        event_epoch = export_epoch - end_offset_ms / 1000.0
    elif first_switched is not None:
        event_epoch = export_epoch - max(0, sys_uptime - first_switched) / 1000.0

    return {
        "timestamp": _format_epoch(event_epoch),
        "flow_id": f"nf9-{sequence}-{index}",
        "source_id": source_id,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "packets": packets,
        "bytes_out": bytes_out,
        "bytes_in": None,
        "duration_ms": duration_ms,
        "direction": direction,
        "tcp_flags": _tcp_flag_text(tcp_flags) if protocol == "TCP" and tcp_flags is not None else None,
        "syn": bool(tcp_flags & 0x02) if protocol == "TCP" and tcp_flags is not None else None,
        "event_type": "flow",
    }


def parse_netflow_v9(data: bytes, *, source_id: str = "netflow-v9") -> list[dict[str, Any]]:
    """Parse one or more NetFlow v9 export packets from a local byte buffer."""
    if len(data) < V9_HEADER.size:
        raise AdapterError("truncated NetFlow v9 header")
    templates: dict[int, list[tuple[int, int]]] = {}
    events: list[dict[str, Any]] = []
    offset = 0
    record_index = 0
    while offset + V9_HEADER.size <= len(data):
        (version, count, sys_uptime, unix_secs, sequence, header_source_id) = V9_HEADER.unpack_from(data, offset)
        if version != 9:
            raise NetFlowVersionError(
                f"NetFlow version {version} is not supported by the v9 parser"
            )
        offset += V9_HEADER.size
        export_epoch = float(unix_secs)
        packet_records = 0
        while offset + 4 <= len(data):
            if count > 0 and packet_records >= count:
                break
            set_id, set_length = struct.unpack_from("!HH", data, offset)
            if set_length < 4 or offset + set_length > len(data):
                raise AdapterError("truncated or invalid NetFlow v9 flowset")
            payload = data[offset + 4:offset + set_length]
            offset += set_length
            if set_id == 0:
                parsed, count_templates = _parse_v9_templates(payload)
                templates.update(parsed)
                packet_records += count_templates
            elif set_id == 1:
                packet_records += _parse_v9_options_templates(payload)
            elif set_id >= 256:
                fields = templates.get(set_id)
                if not fields:
                    # Data without a template cannot be decoded safely; skip it.
                    continue
                record_length = sum(length for _type, length in fields)
                if record_length <= 0:
                    continue
                record_count = len(payload) // record_length
                for local_index in range(record_count):
                    chunk = payload[local_index * record_length:(local_index + 1) * record_length]
                    event = _decode_v9_record(
                        fields, chunk,
                        export_epoch=export_epoch,
                        sys_uptime=sys_uptime,
                        sequence=sequence,
                        index=record_index,
                        source_id=source_id,
                    )
                    record_index += 1
                    events.append(event)
                packet_records += record_count
        if offset == len(data):
            break
        if offset + V9_HEADER.size <= len(data):
            next_version = struct.unpack_from("!H", data, offset)[0]
            if next_version != 9:
                break
    return events


class NetFlowAdapter(InputAdapter):
    """Passive NetFlow v5 and v9 binary export adapter.

    NetFlow v5 is parsed directly. NetFlow v9 parses template/options/data
    flowsets and retains templates across packets in the supplied file. IPFIX
    (version 10) and sFlow use dedicated adapters rather than guessing.
    """

    mode = "replay"

    def __init__(self, path: str | Path, *, source_id: str = "netflow-replay"):
        super().__init__(source_id=source_id)
        self.path = Path(path)

    def iter_events(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            raise AdapterError(f"NetFlow file does not exist: {self.path}")
        data = self.path.read_bytes()
        if len(data) < 2:
            raise AdapterError("truncated NetFlow export")
        version = struct.unpack_from("!H", data, 0)[0]
        if version == 5:
            events = parse_netflow_v5(data, source_id=self.source_id)
        elif version == 9:
            events = parse_netflow_v9(data, source_id=self.source_id)
        elif version == 10:
            raise NetFlowVersionError(
                "NetFlow version 10 is IPFIX; use IPFIXAdapter or --input-format ipfix"
            )
        else:
            raise NetFlowVersionError(f"unsupported NetFlow version {version}")
        for event in events:
            yield event
