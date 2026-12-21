from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path
import struct
import sys

import pytest

from diodeguard.adapters import (
    AdapterError,
    IPFIXAdapter,
    JSONLAdapter,
    NetFlowAdapter,
    NetFlowVersionError,
    PCAPAdapter,
    SFlowAdapter,
    create_adapter,
    detect_adapter_format,
)
from diodeguard.adapters.ipfix import parse_ipfix
from diodeguard.adapters.netflow import parse_netflow_v5, parse_netflow_v9
from diodeguard.adapters.pcap import _parse_tls_client_hello
from diodeguard.adapters.sflow import parse_sflow_v5
from diodeguard.pipeline import PipelineConfig, StreamPipeline, run_adapter
from diodeguard.schema import normalize_event


def _ethernet_ipv4_udp(src: bytes, dst: bytes, sport: int, dport: int, payload: bytes) -> bytes:
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip_len = 20 + len(udp)
    ip = struct.pack(
        "!BBHHHBBH4s4s",
        0x45, 0, ip_len, 1, 0, 64, 17, 0, src, dst,
    )
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    return eth + ip + udp


def _ethernet_ipv4_tcp(src: bytes, dst: bytes, sport: int, dport: int, payload: bytes, flags: int = 0x02) -> bytes:
    tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 0, (5 << 4), flags, 65535, 0, 0) + payload
    ip_len = 20 + len(tcp)
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, ip_len, 2, 0, 64, 6, 0, src, dst)
    eth = b"\x00" * 12 + struct.pack("!H", 0x0800)
    return eth + ip + tcp


def _dns_query_payload(name: str, qtype: int = 16) -> bytes:
    header = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\x00"
    return header + qname + struct.pack("!HH", qtype, 1)


def _write_pcap(path, frames: list[tuple[int, bytes]]):
    header = b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1)
    chunks = [header]
    for index, (seconds, frame) in enumerate(frames):
        chunks.append(struct.pack("<IIII", seconds, index * 1000, len(frame), len(frame)))
        chunks.append(frame)
    path.write_bytes(b"".join(chunks))


def _pcapng_block(endian: str, block_type: int, body: bytes) -> bytes:
    padded = body + b"\x00" * ((-len(body)) % 4)
    total_length = 12 + len(padded)
    return (
        struct.pack(endian + "II", block_type, total_length)
        + padded
        + struct.pack(endian + "I", total_length)
    )


def _write_pcapng(
    path,
    frames: list[tuple[float, bytes]],
    *,
    linktype: int = 1,
    endian: str = "<",
):
    bom = b"\x4d\x3c\x2b\x1a" if endian == "<" else b"\x1a\x2b\x3c\x4d"
    chunks = [
        _pcapng_block(
            endian,
            0x0A0D0D0A,
            bom + struct.pack(endian + "HHq", 1, 0, -1),
        ),
        _pcapng_block(
            endian,
            1,
            struct.pack(endian + "HHI", linktype, 0, 65535),
        ),
    ]
    for ts, frame in frames:
        units = int(round(ts * 1_000_000))
        epb = struct.pack(
            endian + "IIIII",
            0,
            (units >> 32) & 0xFFFFFFFF,
            units & 0xFFFFFFFF,
            len(frame),
            len(frame),
        ) + frame
        chunks.append(_pcapng_block(endian, 6, epb))
    path.write_bytes(b"".join(chunks))


def test_create_adapter_auto_detects_formats_and_rejects_unknown():
    assert detect_adapter_format("sample.pcap") == "pcap"
    assert detect_adapter_format("sample.cap") == "pcap"
    assert detect_adapter_format("sample.pcapng") == "pcap"
    assert detect_adapter_format("sample.nf") == "netflow"
    assert detect_adapter_format("sample.netflow") == "netflow"
    assert detect_adapter_format("sample.jsonl") == "jsonl"
    pcap_adapter = create_adapter("sample.pcap")
    assert isinstance(pcap_adapter, PCAPAdapter)
    assert pcap_adapter.source_id == "pcap-replay"
    netflow_adapter = create_adapter("sample.nf", source_id="custom")
    assert isinstance(netflow_adapter, NetFlowAdapter)
    assert netflow_adapter.source_id == "custom"
    assert isinstance(create_adapter("sample.jsonl"), JSONLAdapter)
    with pytest.raises(ValueError):
        create_adapter("sample.bin", format="unsupported")


def test_jsonl_adapter_iterable_skips_malformed_and_non_objects():
    adapter = JSONLAdapter(['{"timestamp":"2026-01-01T00:00:00Z","flow_id":"a"}\n', "bad\n", "[]\n", "\n"])
    events = list(adapter.iter_events())
    assert events == [{"timestamp": "2026-01-01T00:00:00Z", "flow_id": "a"}]
    assert adapter.parse_errors == 2
    assert adapter.lines_read == 4


def test_pcap_adapter_parses_dns_metadata_and_tcp_syn(tmp_path):
    dns_frame = _ethernet_ipv4_udp(
        bytes([198, 51, 100, 1]), bytes([203, 0, 113, 53]), 53000, 53,
        _dns_query_payload("example.test", 16),
    )
    tcp_frame = _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 2]), bytes([203, 0, 113, 20]), 40000, 443, b"", flags=0x02,
    )
    pcap_path = tmp_path / "sample.pcap"
    _write_pcap(pcap_path, [(1700000000, dns_frame), (1700000001, tcp_frame + b"")])

    adapter = PCAPAdapter(pcap_path, source_id="pcap-test")
    events = list(adapter.iter_events())
    assert len(events) == 2
    dns_event, tcp_event = events
    assert dns_event["event_type"] == "dns"
    assert dns_event["query_name"] == "example.test"
    assert dns_event["record_type"] == "TXT"
    assert dns_event["protocol"] == "UDP"
    assert dns_event["dst_port"] == 53
    assert dns_event["src_ip"] == "198.51.100.1"
    assert dns_event["bytes_in"] is None
    assert dns_event["timestamp"].startswith("2023-11-14T22:13:20")
    assert tcp_event["protocol"] == "TCP"
    assert tcp_event["dst_port"] == 443
    assert tcp_event["syn"] is True
    assert tcp_event["tcp_flags"] == "SYN"
    assert dns_event["flow_id"] == "pcap-000001"
    assert tcp_event["flow_id"] == "pcap-000002"
    assert adapter.events_emitted == 2

    pipeline = StreamPipeline(config=PipelineConfig(source_id="pcap-test"))
    alerts = list(run_adapter(adapter, pipeline))
    assert alerts == []
    assert pipeline.metrics.processed == 2


def test_pcap_adapter_parses_quic_long_header_metadata_only(tmp_path):
    # QUIC v1 Initial long header: fixed bit + type 0 (0xC0), version 1,
    # DCID length 8, SCID length 4, then opaque bytes that must be discarded.
    quic_payload = (
        bytes([0xC0])
        + (1).to_bytes(4, "big")
        + bytes([8])
        + b"\xaa" * 8
        + bytes([4])
        + b"\xbb" * 4
        + b"\x00\x10opaque-packet-bytes"
    )
    frame = _ethernet_ipv4_udp(
        bytes([198, 51, 100, 30]), bytes([203, 0, 113, 60]), 54321, 443, quic_payload,
    )
    pcap_path = tmp_path / "quic.pcap"
    _write_pcap(pcap_path, [(1700000200, frame)])

    events = list(PCAPAdapter(pcap_path, source_id="quic-test").iter_events())
    assert len(events) == 1
    event = events[0]
    assert event["event_type"] == "quic"
    assert event["protocol"] == "UDP"
    assert event["dst_port"] == 443
    assert event["tls_fingerprint"] == "quic-v1-dcid8"
    assert event["tls_version"] == "QUICv1"
    assert event["quic_version"] == "1"
    assert event["quic_packet_type"] == "initial"
    assert event["quic_dcid_len"] == 8
    # Metadata only: no packet payload content is retained anywhere.
    assert "opaque" not in str(event)
    assert "payload" not in event


def test_cli_replays_pcap_through_auto_detected_adapter(monkeypatch, capsys, tmp_path):
    from diodeguard import cli

    dns_frame = _ethernet_ipv4_udp(
        bytes([198, 51, 100, 11]), bytes([203, 0, 113, 53]), 53001, 53,
        _dns_query_payload("safe.example.test", 1),
    )
    pcap_path = tmp_path / "cli-sample.pcap"
    _write_pcap(pcap_path, [(1700000100, dns_frame)])
    output = tmp_path / "pcap-alerts.jsonl"
    monkeypatch.setattr(sys, "argv", [
        "diodeguard.cli", "--input", str(pcap_path), "--output", str(output),
    ])
    cli.main()
    captured = capsys.readouterr().out
    assert output.exists()
    assert '"input_format": "pcap"' in captured
    assert '"processed_events": 1' in captured


def test_tls_client_hello_parses_ja3_metadata_without_payload_decryption():
    host = b"example.test"
    sni_data = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    sni_ext = struct.pack("!HH", 0x0000, len(sni_data)) + sni_data
    versions_data = bytes([2]) + struct.pack("!H", 0x0304)
    versions_ext = struct.pack("!HH", 0x002b, len(versions_data)) + versions_data
    extensions = sni_ext + versions_ext
    body = (
        struct.pack("!H", 0x0303)
        + b"\x00" * 32
        + b"\x00"  # session id length
        + struct.pack("!HH", 2, 0x1301)  # one cipher suite
        + b"\x01\x00"  # compression methods
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    record = b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake
    info = _parse_tls_client_hello(record)
    assert info is not None
    assert info["tls_fingerprint"].startswith("ja3-")
    assert len(info["tls_fingerprint"]) == 4 + 32
    assert info["tls_version"] == "TLS1.3"
    assert info["tls_sni"] == "example.test"
    assert _parse_tls_client_hello(b"not a tls handshake") is None


def test_pcapng_adapter_parses_wireshark_style_capture(tmp_path):
    dns_frame = _ethernet_ipv4_udp(
        bytes([198, 51, 100, 11]), bytes([203, 0, 113, 53]), 53001, 53,
        _dns_query_payload("wireshark.example", 16),
    )
    tcp_frame = _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 12]), bytes([203, 0, 113, 44]), 41000, 443,
        b"", flags=0x02,
    )
    for endian in ("<", ">"):
        path = tmp_path / f"wireshark-{endian == '<'}.pcapng"
        _write_pcapng(path, [(1700000000.25, dns_frame), (1700000001.5, tcp_frame)], endian=endian)
        assert detect_adapter_format(path) == "pcap"
        assert isinstance(create_adapter(path), PCAPAdapter)
        adapter = PCAPAdapter(path, source_id="pcapng-test")
        events = list(adapter.iter_events())
        assert len(events) == 2
        assert adapter.parse_errors == 0
        dns_event, tcp_event = events
        assert dns_event["event_type"] == "dns"
        assert dns_event["query_name"] == "wireshark.example"
        assert dns_event["record_type"] == "TXT"
        assert dns_event["src_ip"] == "198.51.100.11"
        assert dns_event["timestamp"].startswith("2023-11-14T22:13:20.250")
        assert dns_event["flow_id"] == "pcap-000001"
        assert tcp_event["protocol"] == "TCP"
        assert tcp_event["dst_port"] == 443
        assert tcp_event["syn"] is True
        assert tcp_event["flow_id"] == "pcap-000002"


def test_pcapng_interface_options_simple_and_obsolete_blocks(tmp_path):
    frame = _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 14]), bytes([203, 0, 113, 46]), 43000, 443, b"",
        flags=0x02,
    )

    def option(code: int, value: bytes) -> bytes:
        padded = value + b"\x00" * ((-len(value)) % 4)
        return struct.pack("<HH", code, len(value)) + padded

    idb_body = (
        struct.pack("<HHI", 1, 0, 65535)
        + option(9, bytes([9]))  # if_tsresol: nanoseconds
        + option(14, struct.pack("<q", 100))  # if_tsoffset: +100 seconds
        + struct.pack("<HH", 0, 0)
    )
    ns1 = int(round(1700000000.5 * 1_000_000_000))
    epb_body = struct.pack(
        "<IIIII", 0, (ns1 >> 32) & 0xFFFFFFFF, ns1 & 0xFFFFFFFF,
        len(frame), len(frame),
    ) + frame
    ns2 = int(round(1700000001.25 * 1_000_000_000))
    obsolete_body = struct.pack(
        "<HHIIII", 0, 0, (ns2 >> 32) & 0xFFFFFFFF, ns2 & 0xFFFFFFFF,
        len(frame), len(frame),
    ) + frame
    simple_body = struct.pack("<I", len(frame)) + frame
    path = tmp_path / "options.pcapng"
    path.write_bytes(b"".join((
        _pcapng_block(
            "<", 0x0A0D0D0A,
            b"\x4d\x3c\x2b\x1a" + struct.pack("<HHq", 1, 0, -1),
        ),
        _pcapng_block("<", 1, idb_body),
        _pcapng_block("<", 6, epb_body),
        _pcapng_block("<", 0x00000BAD, b"ignored-unknown-block"),
        _pcapng_block("<", 2, obsolete_body),
        _pcapng_block("<", 3, simple_body),
    )))
    adapter = PCAPAdapter(path, source_id="pcapng-options")
    events = list(adapter.iter_events())

    def iso(epoch: float) -> str:
        return datetime.fromtimestamp(epoch, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%S.%f"
        )[:-3] + "Z"

    assert adapter.parse_errors == 0
    assert len(events) == 3
    assert [event["timestamp"] for event in events] == [
        iso(1700000100.5), iso(1700000101.25), iso(1700000101.25),
    ]
    assert all(event["dst_port"] == 443 for event in events)
    assert [event["flow_id"] for event in events] == [
        "pcap-000001", "pcap-000002", "pcap-000003",
    ]


def test_pcap_errors_and_truncated_records(tmp_path):
    missing = tmp_path / "missing.pcap"
    with pytest.raises(AdapterError):
        list(PCAPAdapter(missing).iter_events())

    bad_pcapng = tmp_path / "bad.pcapng"
    bad_pcapng.write_bytes(b"\x0a\x0d\x0d\x0a" + b"\x00" * 40)
    with pytest.raises(AdapterError):
        list(PCAPAdapter(bad_pcapng).iter_events())

    truncated = tmp_path / "truncated.pcap"
    truncated.write_bytes(b"\xd4\xc3\xb2\xa1" + struct.pack("<HHIIII", 2, 4, 0, 0, 65535, 1) + b"\x00" * 8)
    adapter = PCAPAdapter(truncated)
    assert list(adapter.iter_events()) == []
    assert adapter.parse_errors == 1

    garbage = tmp_path / "garbage.pcap"
    _write_pcap(garbage, [(1700000000, b"\x00" * 20)])
    adapter = PCAPAdapter(garbage)
    assert list(adapter.iter_events()) == []
    assert adapter.parse_errors == 1

    truncated_pcapng = tmp_path / "truncated.pcapng"
    valid_bytes = tmp_path / "valid.pcapng"
    _write_pcapng(valid_bytes, [(1700000000, _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 13]), bytes([203, 0, 113, 45]), 42000, 443, b""
    ))])
    truncated_pcapng.write_bytes(valid_bytes.read_bytes()[:-8])
    adapter = PCAPAdapter(truncated_pcapng)
    assert list(adapter.iter_events()) == []
    assert adapter.parse_errors == 1


def _netflow_v5_bytes(version: int = 5) -> bytes:
    header = struct.pack("!HHIIIIBBH", version, 1, 5000, 1700000000, 500000000, 7, 0, 0, 0)
    record = struct.pack(
        "!IIIHHIIIIHHBBBBHHBBH",
        int.from_bytes(bytes([198, 51, 100, 1]), "big"),
        int.from_bytes(bytes([203, 0, 113, 1]), "big"),
        0, 1, 1, 12, 4096, 1000, 2000, 40000, 443, 0, 0x02, 6, 0, 0, 0, 24, 24, 0,
    )
    return header + record


def test_netflow_v5_adapter_and_version_error(tmp_path):
    path = tmp_path / "flow.nf"
    path.write_bytes(_netflow_v5_bytes())
    adapter = NetFlowAdapter(path, source_id="nf-test")
    events = list(adapter.iter_events())
    assert len(events) == 1
    event = events[0]
    assert event["src_ip"] == "198.51.100.1"
    assert event["dst_ip"] == "203.0.113.1"
    assert event["src_port"] == 40000
    assert event["dst_port"] == 443
    assert event["protocol"] == "TCP"
    assert event["packets"] == 12
    assert event["bytes_out"] == 4096
    assert event["bytes_in"] is None
    assert event["duration_ms"] == 1000.0
    assert event["syn"] is True
    assert event["source_id"] == "nf-test"
    normalized = normalize_event(event)
    assert normalized.bytes_in is None
    assert normalized.protocol == "TCP"

    with pytest.raises(NetFlowVersionError):
        parse_netflow_v5(_netflow_v5_bytes(version=9))
    with pytest.raises(AdapterError):
        list(NetFlowAdapter(tmp_path / "missing.nf").iter_events())
    with pytest.raises(AdapterError):
        parse_netflow_v5(_netflow_v5_bytes()[:30])


def _netflow_v9_template_set(template_id: int = 256) -> bytes:
    fields = [
        (8, 4), (12, 4), (7, 2), (11, 2), (4, 1),
        (2, 4), (1, 4), (21, 4), (22, 4), (6, 1),
    ]
    body = struct.pack("!HH", template_id, len(fields))
    for field_type, length in fields:
        body += struct.pack("!HH", field_type, length)
    return struct.pack("!HH", 0, 4 + len(body)) + body


def _netflow_v9_data_set(template_id: int = 256, *, src: bytes = bytes([198, 51, 100, 7])) -> bytes:
    record = (
        src
        + bytes([203, 0, 113, 9])
        + struct.pack("!HH", 41000, 443)
        + bytes([6])
        + struct.pack("!IIII", 5, 2048, 4000, 1000)
        + bytes([0x02])
    )
    payload = record + b"\x00" * ((4 - len(record) % 4) % 4)
    return struct.pack("!HH", template_id, 4 + len(payload)) + payload


def _netflow_v9_packet(*, count: int, sys_uptime: int = 5000,
                       sequence: int = 3, set_bytes: bytes) -> bytes:
    header = struct.pack("!HHIIII", 9, count, sys_uptime, 1700000000, sequence, 1)
    return header + set_bytes


def test_netflow_v9_template_and_data_flowsets_persist_across_packets(tmp_path):
    template_packet = _netflow_v9_packet(count=1, set_bytes=_netflow_v9_template_set())
    data_packet = _netflow_v9_packet(
        count=1, sequence=4, set_bytes=_netflow_v9_data_set(),
    )
    data = template_packet + data_packet
    path = tmp_path / "flows.nfv9"
    path.write_bytes(data)
    assert detect_adapter_format(path) == "netflow"
    adapter = NetFlowAdapter(path, source_id="nf9-test")
    events = list(adapter.iter_events())
    assert len(events) == 1
    event = events[0]
    assert event["src_ip"] == "198.51.100.7"
    assert event["dst_ip"] == "203.0.113.9"
    assert event["src_port"] == 41000
    assert event["dst_port"] == 443
    assert event["protocol"] == "TCP"
    assert event["packets"] == 5
    assert event["bytes_out"] == 2048
    assert event["bytes_in"] is None
    assert event["duration_ms"] == 3000.0
    assert event["syn"] is True
    assert event["source_id"] == "nf9-test"
    assert event["timestamp"].startswith("2023-11-14T22:13:19")
    normalized = normalize_event(event)
    assert normalized.bytes_in is None
    assert normalized.timestamp.endswith("Z")

    # Direct parser also rejects corrupt envelopes/versions.
    with pytest.raises(AdapterError):
        parse_netflow_v9(b"\x00\x09")
    with pytest.raises(NetFlowVersionError):
        parse_netflow_v9(struct.pack("!HHIIII", 5, 0, 0, 0, 0, 0))
    with pytest.raises(AdapterError):
        parse_netflow_v9(_netflow_v9_packet(count=1, set_bytes=_netflow_v9_template_set())[:-3])


def test_netflow_v9_ipv6_fields_and_unresolved_template_skip():
    fields = [(27, 16), (28, 16), (7, 2), (11, 2), (4, 1), (2, 4), (1, 4), (152, 8), (153, 8)]
    template_body = struct.pack("!HH", 300, len(fields))
    for field_type, length in fields:
        template_body += struct.pack("!HH", field_type, length)
    template_set = struct.pack("!HH", 0, 4 + len(template_body)) + template_body
    src = bytes.fromhex("20010db8000000000000000000000001")
    dst = bytes.fromhex("20010db8000000000000000000000002")
    record = src + dst + struct.pack("!HH", 50000, 8443) + bytes([6])
    record += struct.pack("!IIQQ", 2, 300, 1700000001000, 1700000001250)
    payload = record + b"\x00" * ((4 - len(record) % 4) % 4)
    data_set = struct.pack("!HH", 300, 4 + len(payload)) + payload
    data = _netflow_v9_packet(count=2, set_bytes=template_set + data_set)
    events = parse_netflow_v9(data, source_id="nf9-v6")
    assert len(events) == 1
    event = events[0]
    assert event["src_ip"] == "2001:db8::1"
    assert event["dst_ip"] == "2001:db8::2"
    assert event["dst_port"] == 8443
    assert event["duration_ms"] == 250.0
    assert event["timestamp"].startswith("2023-11-14T22:13:21")

    # Data referencing a template that was never shipped is skipped safely.
    only_data = _netflow_v9_packet(count=1, set_bytes=_netflow_v9_data_set(template_id=999))
    assert parse_netflow_v9(only_data) == []


def _ipfix_template_set(template_id: int, *, include_options: bool = False) -> bytes:
    fields = [
        (8, 4, 0), (12, 4, 0), (7, 2, 0), (11, 2, 0), (4, 1, 0),
        (2, 4, 0), (1, 4, 0), (152, 8, 0), (153, 8, 0),
        (100, 4, 4242),  # enterprise-specific information element
    ]
    body = struct.pack("!HH", template_id, len(fields))
    if include_options:
        body = struct.pack("!HHH", template_id, len(fields), 1)
    for field_type, length, enterprise in fields:
        if enterprise:
            body += struct.pack("!HHI", field_type | 0x8000, length, enterprise)
        else:
            body += struct.pack("!HH", field_type, length)
    set_id = 3 if include_options else 2
    return struct.pack("!HH", set_id, 4 + len(body)) + body


def _ipfix_record_bytes() -> bytes:
    return (
        bytes([198, 51, 100, 21]) + bytes([203, 0, 113, 21])
        + struct.pack("!HH", 45000, 443) + bytes([6])
        + struct.pack("!IIQQ", 3, 1500, 1700000100000, 1700000102000)
        + struct.pack("!I", 99)
    )


def test_ipfix_templates_enterprise_ie_options_and_timestamps(tmp_path):
    template_set = _ipfix_template_set(256) + _ipfix_template_set(257, include_options=True)
    record = _ipfix_record_bytes()
    payload = record + b"\x00" * ((4 - len(record) % 4) % 4)
    data_set = struct.pack("!HH", 256, 4 + len(payload)) + payload
    body = template_set + data_set
    message_length = 16 + len(body)
    message = struct.pack("!HHIII", 10, message_length, 1700000000, 42, 7) + body
    path = tmp_path / "export.ipfix"
    path.write_bytes(message)
    assert detect_adapter_format(path) == "ipfix"
    adapter = IPFIXAdapter(path, source_id="ipfix-test")
    events = list(adapter.iter_events())
    assert len(events) == 1
    event = events[0]
    assert event["src_ip"] == "198.51.100.21"
    assert event["dst_ip"] == "203.0.113.21"
    assert event["src_port"] == 45000
    assert event["dst_port"] == 443
    assert event["protocol"] == "TCP"
    assert event["packets"] == 3
    assert event["bytes_out"] == 1500
    assert event["duration_ms"] == 2000.0
    assert event["timestamp"].startswith("2023-11-14T22:15:02")
    assert event["source_id"] == "ipfix-test"
    assert "payload" not in event

    # Explicit parser error paths.
    with pytest.raises(AdapterError):
        parse_ipfix(b"\x00\x0a")
    with pytest.raises(NetFlowVersionError):
        parse_ipfix(_netflow_v5_bytes())
    truncated = struct.pack("!HHIII", 10, 40, 1700000000, 1, 1)
    with pytest.raises(AdapterError):
        parse_ipfix(truncated)
    with pytest.raises(AdapterError):
        list(IPFIXAdapter(tmp_path / "missing.ipfix").iter_events())


def test_ipfix_ipv6_and_variable_length_record():
    # Template with an IPv6 pair and one variable-length field (source ID).
    fields = [(27, 16, 0), (28, 16, 0), (7, 2, 0), (11, 2, 0), (4, 1, 0), (1, 4, 0)]
    body = struct.pack("!HH", 258, len(fields) + 1)
    for field_type, length, _enterprise in fields:
        body += struct.pack("!HH", field_type, length)
    body += struct.pack("!HH", 100, 0xFFFF)
    template_set = struct.pack("!HH", 2, 4 + len(body)) + body
    src = bytes.fromhex("20010db80000000000000000000000aa")
    dst = bytes.fromhex("20010db80000000000000000000000bb")
    record = src + dst + struct.pack("!HH", 51000, 53) + bytes([17]) + struct.pack("!I", 400)
    record += bytes([4]) + b"flow"  # variable-length string, length prefix 4
    padding = b"\x00" * ((4 - len(record) % 4) % 4)
    data_set = struct.pack("!HH", 258, 4 + len(record) + len(padding)) + record + padding
    body_all = template_set + data_set
    message = struct.pack("!HHIII", 10, 16 + len(body_all), 1700000200, 9, 2) + body_all
    events = parse_ipfix(message, source_id="ipfix-v6")
    assert len(events) == 1
    event = events[0]
    assert event["src_ip"] == "2001:db8::aa"
    assert event["dst_ip"] == "2001:db8::bb"
    assert event["protocol"] == "UDP"
    assert event["bytes_out"] == 400
    assert event["bytes_in"] is None


def _sflow_raw_header_record(frame: bytes, *, frame_length: int | None = None) -> bytes:
    padded_len = len(frame) + ((4 - len(frame) % 4) % 4)
    header_bytes = frame + b"\x00" * (padded_len - len(frame))
    body = struct.pack("!IIII", 1, frame_length or len(frame), 4, len(frame)) + header_bytes
    return struct.pack("!II", 1, len(body)) + body


def _sflow_flow_sample(record_bytes: bytes, *, sequence: int = 77,
                       sampling_rate: int = 1024, expanded: bool = False) -> bytes:
    if expanded:
        body = struct.pack(
            "!IIIIIIIIIII",
            sequence, 0, 1, sampling_rate, 10000, 0, 0, 1, 0, 2, 1,
        ) + record_bytes
        sample_type = 3
    else:
        body = struct.pack("!IIIIIIII", sequence, 1, sampling_rate, 10000, 0, 1, 2, 1) + record_bytes
        sample_type = 1
    return struct.pack("!II", sample_type, len(body)) + body


def _sflow_datagram(samples: list[bytes], *, sequence: int = 7) -> bytes:
    header = struct.pack("!II", 5, 1) + bytes([198, 51, 100, 99])
    header += struct.pack("!IIII", 0, sequence, 123456, len(samples))
    return header + b"".join(samples)


def test_sflow_v5_flow_sample_extracts_header_metadata_without_payload(tmp_path):
    frame = _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 31]), bytes([203, 0, 113, 31]), 44000, 443, b"", flags=0x02,
    )
    record_bytes = _sflow_raw_header_record(frame)
    datagram = _sflow_datagram([_sflow_flow_sample(record_bytes)])
    path = tmp_path / "sample.sflow"
    path.write_bytes(datagram)
    assert detect_adapter_format(path) == "sflow"
    adapter = SFlowAdapter(path, source_id="sflow-test", base_epoch=1700000300.0)
    events = list(adapter.iter_events())
    assert len(events) == 1
    event = events[0]
    assert event["src_ip"] == "198.51.100.31"
    assert event["dst_ip"] == "203.0.113.31"
    assert event["src_port"] == 44000
    assert event["dst_port"] == 443
    assert event["protocol"] == "TCP"
    assert event["syn"] is True
    assert event["bytes_out"] == len(frame)
    assert event["bytes_in"] is None
    assert event["flow_id"] == "sflow-7-0-0"
    assert event["source_id"] == "sflow-test"
    assert event["timestamp"].startswith("2023-11-14T22:18:20")
    assert event["sampling_rate"] == 1024
    assert "payload" not in event
    assert "app_payload" not in event
    normalized = normalize_event(event)
    assert normalized.bytes_in is None
    assert normalized.event_type == "flow"


def test_sflow_v5_expanded_sample_multiple_datagrams_and_errors():
    frame_a = _ethernet_ipv4_udp(
        bytes([198, 51, 100, 41]), bytes([203, 0, 113, 53]), 53000, 53,
        _dns_query_payload("example.test", 1),
    )
    frame_b = _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 42]), bytes([203, 0, 113, 42]), 40001, 8443, b"", flags=0x02,
    )
    first = _sflow_datagram([
        _sflow_flow_sample(_sflow_raw_header_record(frame_a), expanded=True, sequence=1),
    ], sequence=10)
    second = _sflow_datagram([
        _sflow_flow_sample(_sflow_raw_header_record(frame_b), sequence=2),
    ], sequence=11)
    events = parse_sflow_v5(first + second, source_id="sf-multi", base_epoch=1700000400.0)
    assert len(events) == 2
    assert events[0]["event_type"] == "dns"
    assert events[0]["query_name"] == "example.test"
    assert events[0]["record_type"] == "A"
    assert events[1]["dst_port"] == 8443
    assert events[1]["flow_id"] == "sflow-11-0-0"

    with pytest.raises(AdapterError):
        parse_sflow_v5(b"\x00\x00")
    with pytest.raises(AdapterError):
        parse_sflow_v5(struct.pack("!II", 4, 1) + b"\x00" * 24)
    with pytest.raises(AdapterError):
        parse_sflow_v5(_sflow_datagram([_sflow_flow_sample(_sflow_raw_header_record(frame_b))])[:-4])
    with pytest.raises(AdapterError):
        list(SFlowAdapter(Path("definitely-missing.sflow")).iter_events())


def test_create_adapter_detects_new_binary_formats_by_magic_and_explicit_override(tmp_path):
    ipfix_path = tmp_path / "capture.bin"
    record = _ipfix_record_bytes()
    payload = record + b"\x00" * ((4 - len(record) % 4) % 4)
    data_set = struct.pack("!HH", 256, 4 + len(payload)) + payload
    template_set = _ipfix_template_set(256)
    body = template_set + data_set
    ipfix_path.write_bytes(struct.pack("!HHIII", 10, 16 + len(body), 1700000000, 1, 1) + body)
    assert detect_adapter_format(ipfix_path) == "ipfix"
    assert isinstance(create_adapter(ipfix_path), IPFIXAdapter)

    v9_path = tmp_path / "capture-nfv9.dat"
    v9_path.write_bytes(_netflow_v9_packet(
        count=1, set_bytes=_netflow_v9_template_set(),
    ) + _netflow_v9_packet(count=1, set_bytes=_netflow_v9_data_set()))
    assert detect_adapter_format(v9_path) == "netflow"
    assert isinstance(create_adapter(v9_path), NetFlowAdapter)

    sflow_path = tmp_path / "capture-sf.dat"
    frame = _ethernet_ipv4_udp(
        bytes([198, 51, 100, 51]), bytes([203, 0, 113, 53]), 53001, 53,
        _dns_query_payload("magic.test", 1),
    )
    sflow_path.write_bytes(_sflow_datagram([_sflow_flow_sample(_sflow_raw_header_record(frame))]))
    assert detect_adapter_format(sflow_path) == "sflow"
    assert isinstance(create_adapter(sflow_path), SFlowAdapter)

    events = list(create_adapter(sflow_path, format="sflow", base_epoch=1700000000.0).iter_events())
    assert len(events) == 1
    assert events[0]["query_name"] == "magic.test"


def test_cli_replays_ipfix_and_sflow_auto_detected(capsys, monkeypatch, tmp_path):
    from diodeguard import cli

    frame = _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 61]), bytes([203, 0, 113, 61]), 41000, 443, b"", flags=0x02,
    )
    sflow_path = tmp_path / "cli-sample.sflow"
    sflow_path.write_bytes(_sflow_datagram([
        _sflow_flow_sample(_sflow_raw_header_record(frame)),
    ]))
    output = tmp_path / "sflow-alerts.jsonl"
    monkeypatch.setattr(sys, "argv", [
        "diodeguard.cli", "--input", str(sflow_path), "--output", str(output),
        "--sflow-base-epoch", "1700000500",
    ])
    cli.main()
    captured = capsys.readouterr().out
    assert output.exists()
    assert '"input_format": "sflow"' in captured
    assert '"processed_events": 1' in captured


def _tls_client_hello_payload(sni: str = "example.test") -> bytes:
    host = sni.encode("ascii")
    sni_data = struct.pack("!HBH", len(host) + 3, 0, len(host)) + host
    sni_ext = struct.pack("!HH", 0x0000, len(sni_data)) + sni_data
    versions_data = bytes([2]) + struct.pack("!H", 0x0304)
    versions_ext = struct.pack("!HH", 0x002B, len(versions_data)) + versions_data
    extensions = sni_ext + versions_ext
    body = (
        struct.pack("!H", 0x0303)
        + b"\x00" * 32
        + b"\x00"
        + struct.pack("!HH", 2, 0x1301)
        + b"\x01\x00"
        + struct.pack("!H", len(extensions)) + extensions
    )
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


def _tls_server_hello_payload(cipher: int = 0x1301) -> bytes:
    ext = struct.pack("!HHH", 0x002B, 2, 0x0304)  # supported_versions TLS 1.3
    body = (
        struct.pack("!H", 0x0303)
        + b"\x22" * 32
        + b"\x00"
        + struct.pack("!HB", cipher, 0)
        + struct.pack("!H", len(ext))
        + ext
    )
    handshake = struct.pack("!B", 0x02) + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(handshake)) + handshake


def test_pcap_adapter_extracts_ja4_and_ja3s_metadata(tmp_path):
    client_frame = _ethernet_ipv4_tcp(
        bytes([198, 51, 100, 12]), bytes([203, 0, 113, 44]), 51234, 443,
        _tls_client_hello_payload("c2.example.org"),
    )
    server_frame = _ethernet_ipv4_tcp(
        bytes([203, 0, 113, 44]), bytes([198, 51, 100, 12]), 443, 51234,
        _tls_server_hello_payload(),
    )
    pcap_path = tmp_path / "tls-pair.pcap"
    _write_pcap(pcap_path, [(1700000000, client_frame), (1700000001, server_frame)])
    events = list(PCAPAdapter(pcap_path).iter_events())
    assert len(events) == 2
    assert events[0]["tls_fingerprint"].startswith("ja3-")
    assert events[0]["tls_ja4"].startswith("t13d")
    assert events[0]["tls_sni"] == "c2.example.org"
    assert events[1]["tls_ja3s"].startswith("ja3s-")
    assert events[1]["tls_version"] == "TLS1.3"
    assert "payload" not in events[0]
    assert "payload" not in events[1]


def test_pcap_adapter_extracts_quic_short_header_metadata_only(tmp_path):
    # Short-header QUIC: header form bit 0 (0x00) + fixed bit 1 (0x40), >= 13 bytes
    short_payload = bytes([0x43]) + b"\xaa" * 24
    frame = _ethernet_ipv4_udp(
        bytes([198, 51, 100, 19]), bytes([203, 0, 113, 49]), 54321, 443, short_payload,
    )
    pcap_path = tmp_path / "quic-short.pcap"
    _write_pcap(pcap_path, [(1700000000, frame)])
    events = list(PCAPAdapter(pcap_path).iter_events())
    assert len(events) == 1
    ev = events[0]
    assert ev["event_type"] == "quic"
    assert ev["quic_packet_type"] == "short_header"
    assert ev["tls_fingerprint"] == "quic-short-header"
    assert "payload" not in ev
