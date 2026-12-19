from __future__ import annotations

from datetime import datetime, timezone
import ipaddress
from pathlib import Path
import struct
from typing import Any, Iterator

from .base import AdapterError, InputAdapter
from .netflow import PROTOCOL_NAMES, NetFlowVersionError, _format_epoch, _tcp_flag_text

IPFIX_HEADER = struct.Struct("!HHIII")
IPFIX_FIELD_ENTERPRISE_BIT = 0x8000
VARIABLE_LENGTH = 0xFFFF


def _parse_ipfix_templates(payload: bytes) -> dict[int, list[tuple[int, int, int]]]:
    templates: dict[int, list[tuple[int, int, int]]] = {}
    pos = 0
    while pos + 4 <= len(payload):
        template_id, field_count = struct.unpack_from("!HH", payload, pos)
        pos += 4
        if field_count == 0 or field_count > 256:
            break
        fields: list[tuple[int, int, int]] = []
        valid = True
        for _ in range(field_count):
            if pos + 4 > len(payload):
                valid = False
                break
            raw_id, length = struct.unpack_from("!HH", payload, pos)
            pos += 4
            enterprise = 0
            if raw_id & IPFIX_FIELD_ENTERPRISE_BIT:
                if pos + 4 > len(payload):
                    valid = False
                    break
                enterprise = struct.unpack_from("!I", payload, pos)[0]
                pos += 4
                raw_id &= 0x7FFF
            fields.append((raw_id, length, enterprise))
        if not valid:
            break
        templates[template_id] = fields
    return templates


def _parse_ipfix_options_templates(payload: bytes) -> dict[int, list[tuple[int, int, int]]]:
    templates: dict[int, list[tuple[int, int, int]]] = {}
    pos = 0
    while pos + 6 <= len(payload):
        template_id, field_count, scope_count = struct.unpack_from("!HHH", payload, pos)
        pos += 6
        if field_count == 0 or field_count > 256 or scope_count > field_count:
            break
        fields: list[tuple[int, int, int]] = []
        valid = True
        for _ in range(field_count):
            if pos + 4 > len(payload):
                valid = False
                break
            raw_id, length = struct.unpack_from("!HH", payload, pos)
            pos += 4
            enterprise = 0
            if raw_id & IPFIX_FIELD_ENTERPRISE_BIT:
                if pos + 4 > len(payload):
                    valid = False
                    break
                enterprise = struct.unpack_from("!I", payload, pos)[0]
                pos += 4
                raw_id &= 0x7FFF
            fields.append((raw_id, length, enterprise))
        if not valid:
            break
        templates[template_id] = fields
    return templates


def _read_field_value(data: bytes, pos: int, length: int) -> tuple[bytes, int]:
    if length == VARIABLE_LENGTH:
        if pos >= len(data):
            return b"", pos
        short = data[pos]
        pos += 1
        if short == 255:
            if pos + 2 > len(data):
                return b"", len(data)
            actual = struct.unpack_from("!H", data, pos)[0]
            pos += 2
        else:
            actual = short
        value = data[pos:pos + actual]
        return value, pos + actual
    value = data[pos:pos + length]
    return value, pos + length


def _uint(raw: bytes | None) -> int | None:
    if raw is None or not raw:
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


def _decode_ipfix_record(
    fields: list[tuple[int, int, int]],
    raw_values: dict[int, bytes],
    *,
    export_epoch: float,
    sequence: int,
    record_index: int,
    source_id: str,
) -> dict[str, Any]:
    src_ip = _address(raw_values.get(8), 4) or _address(raw_values.get(27), 6)
    dst_ip = _address(raw_values.get(12), 4) or _address(raw_values.get(28), 6)
    src_port = _uint(raw_values.get(7))
    dst_port = _uint(raw_values.get(11))
    protocol_num = _uint(raw_values.get(4))
    protocol = PROTOCOL_NAMES.get(protocol_num, str(protocol_num)) if protocol_num is not None else None
    packets = _uint(raw_values.get(2)) if 2 in raw_values else _uint(raw_values.get(24))
    bytes_out = _uint(raw_values.get(1)) if 1 in raw_values else _uint(raw_values.get(23))
    tcp_flags = _uint(raw_values.get(6))
    direction_num = _uint(raw_values.get(61))
    direction = {0: "ingress", 1: "egress"}.get(direction_num, "observed")

    start_ms = _uint(raw_values.get(152))
    end_ms = _uint(raw_values.get(153))
    start_sec = _uint(raw_values.get(150))
    end_sec = _uint(raw_values.get(151))
    duration_ms: float | None = None
    event_epoch = export_epoch
    if start_ms is not None and end_ms is not None and end_ms >= start_ms:
        duration_ms = float(end_ms - start_ms)
        event_epoch = end_ms / 1000.0
    elif start_ms is not None:
        event_epoch = start_ms / 1000.0
    elif end_ms is not None:
        event_epoch = end_ms / 1000.0
    elif start_sec is not None and end_sec is not None:
        duration_ms = float(max(0, end_sec - start_sec)) * 1000.0
        event_epoch = float(end_sec)
    elif start_sec is not None:
        event_epoch = float(start_sec)
    elif end_sec is not None:
        event_epoch = float(end_sec)

    return {
        "timestamp": _format_epoch(event_epoch),
        "flow_id": f"ipfix-{sequence}-{record_index}",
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


def parse_ipfix(data: bytes, *, source_id: str = "ipfix") -> list[dict[str, Any]]:
    """Parse IPFIX (RFC 7011) messages from a local byte buffer."""
    if len(data) < IPFIX_HEADER.size:
        raise AdapterError("truncated IPFIX message header")
    templates: dict[tuple[int, int], list[tuple[int, int, int]]] = {}
    events: list[dict[str, Any]] = []
    offset = 0
    record_index = 0
    while offset + IPFIX_HEADER.size <= len(data):
        version, message_length, export_time, sequence, observation_domain = IPFIX_HEADER.unpack_from(data, offset)
        if version != 10:
            raise NetFlowVersionError(
                f"version {version} is not IPFIX (expected version 10); use NetFlowAdapter for v5/v9"
            )
        if message_length < IPFIX_HEADER.size or offset + message_length > len(data):
            raise AdapterError("truncated or invalid IPFIX message length")
        message_end = offset + message_length
        cursor = offset + IPFIX_HEADER.size
        offset = message_end
        while cursor + 4 <= message_end:
            set_id, set_length = struct.unpack_from("!HH", data, cursor)
            if set_length < 4 or cursor + set_length > message_end:
                raise AdapterError("truncated or invalid IPFIX set")
            payload = data[cursor + 4:cursor + set_length]
            cursor += set_length
            if set_id == 2:
                parsed = _parse_ipfix_templates(payload)
                for template_id, fields in parsed.items():
                    templates[(observation_domain, template_id)] = fields
            elif set_id == 3:
                parsed = _parse_ipfix_options_templates(payload)
                for template_id, fields in parsed.items():
                    templates[(observation_domain, template_id)] = fields
            elif set_id >= 256:
                fields = templates.get((observation_domain, set_id))
                if not fields:
                    continue
                if any(length == VARIABLE_LENGTH for _t, length, _e in fields):
                    pos = 0
                    while pos < len(payload):
                        remaining = len(payload) - pos
                        if remaining < 4 and not any(payload[pos:]):
                            break  # set padding (at most 3 zero bytes)
                        record_values: dict[int, bytes] = {}
                        start_pos = pos
                        valid_record = True
                        for field_type, length, enterprise in fields:
                            value, pos = _read_field_value(payload, pos, length)
                            if pos > len(payload):
                                valid_record = False
                                break
                            if enterprise == 0:
                                record_values[field_type] = value
                        if not valid_record or pos <= start_pos:
                            break
                        events.append(_decode_ipfix_record(
                            fields, record_values,
                            export_epoch=float(export_time),
                            sequence=sequence,
                            record_index=record_index,
                            source_id=source_id,
                        ))
                        record_index += 1
                else:
                    record_length = sum(length for _t, length, _e in fields)
                    if record_length <= 0:
                        continue
                    record_count = len(payload) // record_length
                    for local_index in range(record_count):
                        chunk = payload[local_index * record_length:(local_index + 1) * record_length]
                        pos = 0
                        record_values: dict[int, bytes] = {}
                        for field_type, length, enterprise in fields:
                            value = chunk[pos:pos + length]
                            pos += length
                            if enterprise == 0:
                                record_values[field_type] = value
                        events.append(_decode_ipfix_record(
                            fields, record_values,
                            export_epoch=float(export_time),
                            sequence=sequence,
                            record_index=record_index,
                            source_id=source_id,
                        ))
                        record_index += 1
    return events


class IPFIXAdapter(InputAdapter):
    """Passive IPFIX (NetFlow v10) binary export adapter; templates are local to the file."""

    mode = "replay"

    def __init__(self, path: str | Path, *, source_id: str = "ipfix-replay"):
        super().__init__(source_id=source_id)
        self.path = Path(path)

    def iter_events(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            raise AdapterError(f"IPFIX file does not exist: {self.path}")
        data = self.path.read_bytes()
        for event in parse_ipfix(data, source_id=self.source_id):
            yield event
