from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import struct
import time
from typing import Any, Iterator

from .base import AdapterError, InputAdapter
from .pcap import _parse_frame

SFLOW_VERSION = 5
SFLOW_HEADER = struct.Struct("!II")  # version, address_type
FLOW_SAMPLE = 1
COUNTER_SAMPLE = 2
EXPANDED_FLOW_SAMPLE = 3
EXPANDED_COUNTER_SAMPLE = 4
RAW_PACKET_HEADER = 1

HEADER_PROTOCOL_TO_LINKTYPE = {
    1: 1,    # Ethernet
    11: 101,  # IPv4
    12: 101,  # IPv6
}


def _format_epoch(epoch: float) -> str:
    return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%S.%f"
    )[:-3] + "Z"


def _skip_address(data: bytes, pos: int, address_type: int) -> tuple[int, str | None]:
    if address_type == 1:
        if pos + 4 > len(data):
            raise AdapterError("truncated sFlow IPv4 agent address")
        return pos + 4, ".".join(str(b) for b in data[pos:pos + 4])
    if address_type == 2:
        if pos + 16 > len(data):
            raise AdapterError("truncated sFlow IPv6 agent address")
        raw = data[pos:pos + 16]
        return pos + 16, ":".join(raw[i:i + 2].hex() for i in range(0, 16, 2))
    raise AdapterError(f"unsupported sFlow address type {address_type}")


def _parse_flow_sample(
    data: bytes,
    pos: int,
    end: int,
    *,
    expanded: bool,
) -> tuple[list[dict[str, Any]], int, dict[str, Any]]:
    """Parse one flow sample body; returns (raw records, new pos, sample meta)."""
    if expanded:
        if pos + 44 > end:
            raise AdapterError("truncated expanded sFlow flow sample")
        unpacked = struct.unpack_from("!IIIIIIIIIII", data, pos)
        (
            sequence, _source_type, _source_index, sampling_rate, _sample_pool,
            _drops, _input_format, _input_value, _output_format, _output_value,
            record_count,
        ) = unpacked
        pos += 44
    else:
        if pos + 32 > end:
            raise AdapterError("truncated sFlow flow sample")
        unpacked = struct.unpack_from("!IIIIIIII", data, pos)
        (
            sequence, _source_id, sampling_rate, _sample_pool,
            _drops, _input, _output, record_count,
        ) = unpacked
        pos += 32
    meta = {"sequence": sequence, "sampling_rate": sampling_rate}
    records: list[dict[str, Any]] = []
    for _ in range(record_count):
        if pos + 8 > end:
            raise AdapterError("truncated sFlow flow record header")
        data_format, record_length = struct.unpack_from("!II", data, pos)
        pos += 8
        if pos + record_length > end:
            raise AdapterError("truncated sFlow flow record payload")
        record = data[pos:pos + record_length]
        pos += record_length
        enterprise = data_format >> 12
        fmt = data_format & 0x0FFF
        if enterprise == 0 and fmt == RAW_PACKET_HEADER:
            if len(record) < 16:
                raise AdapterError("truncated sFlow raw packet header record")
            header_protocol, frame_length, _stripped, header_size = struct.unpack_from(
                "!IIII", record, 0
            )
            header_bytes = record[16:16 + header_size]
            linktype = HEADER_PROTOCOL_TO_LINKTYPE.get(header_protocol)
            if linktype is None or not header_bytes:
                continue
            try:
                parsed = _parse_frame(header_bytes, linktype)
            except Exception:
                parsed = None
            if not parsed:
                continue
            parsed["bytes_out"] = frame_length
            records.append(parsed)
        # Extended records (switch/router/interface) and unknown records are
        # skipped: their values are not required for the metadata detectors.
    return records, pos, meta


def parse_sflow_v5(
    data: bytes,
    *,
    source_id: str = "sflow-v5",
    base_epoch: float | None = None,
    max_datagrams: int = 100_000,
) -> list[dict[str, Any]]:
    """Parse concatenated sFlow v5 datagrams from a local byte buffer.

    sFlow datagrams do not carry a wall-clock timestamp; ``base_epoch`` supplies
    the collection/receipt time used for emitted events (defaults to now).
    Raw packet headers are reduced to header metadata using the same
    non-decrypting parser as the PCAP adapter; payload bytes are discarded.
    """
    if len(data) < SFLOW_HEADER.size:
        raise AdapterError("truncated sFlow v5 header")
    collected_epoch = float(base_epoch if base_epoch is not None else time.time())
    events: list[dict[str, Any]] = []
    pos = 0
    datagram_index = 0
    while pos < len(data):
        if datagram_index >= max_datagrams:
            raise AdapterError("sFlow datagram count exceeds configured bound")
        if pos + 8 > len(data):
            raise AdapterError("truncated sFlow v5 datagram header")
        version, address_type = SFLOW_HEADER.unpack_from(data, pos)
        if version != SFLOW_VERSION:
            raise AdapterError(f"unsupported sFlow version {version}; only v5 is supported")
        pos += 8
        pos, agent = _skip_address(data, pos, address_type)
        if pos + 16 > len(data):
            raise AdapterError("truncated sFlow v5 datagram body")
        (
            _sub_agent_id, sequence_number, _uptime_ms, sample_count,
        ) = struct.unpack_from("!IIII", data, pos)
        pos += 16
        datagram_events: list[dict[str, Any]] = []
        for sample_index in range(sample_count):
            if pos + 8 > len(data):
                raise AdapterError("truncated sFlow sample header")
            sample_data_format, sample_length = struct.unpack_from("!II", data, pos)
            pos += 8
            if pos + sample_length > len(data):
                raise AdapterError("truncated sFlow sample payload")
            sample_end = pos + sample_length
            enterprise = sample_data_format >> 12
            sample_format = sample_data_format & 0x0FFF
            if enterprise == 0 and sample_format in (FLOW_SAMPLE, EXPANDED_FLOW_SAMPLE):
                records, parsed_pos, meta = _parse_flow_sample(
                    data, pos, sample_end,
                    expanded=sample_format == EXPANDED_FLOW_SAMPLE,
                )
                if parsed_pos != sample_end:
                    # Trust the sample length envelope and skip trailing padding.
                    pass
                record_index = 0
                for record in records:
                    record["timestamp"] = _format_epoch(collected_epoch)
                    record["flow_id"] = (
                        f"sflow-{sequence_number}-{sample_index}-{record_index}"
                    )
                    record["source_id"] = source_id
                    record["event_type"] = record.get("event_type", "flow")
                    record["direction"] = "observed"
                    record["sflow_agent"] = agent
                    record["sampling_rate"] = meta["sampling_rate"]
                    datagram_events.append(record)
                    record_index += 1
            pos = sample_end
        events.extend(datagram_events)
        datagram_index += 1
    return events


class SFlowAdapter(InputAdapter):
    """Passive sFlow v5 datagram-file adapter (local offline replay).

    This adapter parses sFlow v5 flow samples carrying raw packet headers. It
    never binds a UDP socket or receives live network traffic; live collection
    is expected to deposit datagrams/files into the read-only spool.
    """

    mode = "replay"

    def __init__(
        self,
        path: str | Path,
        *,
        source_id: str = "sflow-replay",
        base_epoch: float | None = None,
    ):
        super().__init__(source_id=source_id)
        self.path = Path(path)
        self.base_epoch = base_epoch

    def iter_events(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            raise AdapterError(f"sFlow file does not exist: {self.path}")
        data = self.path.read_bytes()
        for event in parse_sflow_v5(
            data, source_id=self.source_id, base_epoch=self.base_epoch
        ):
            yield event
