from __future__ import annotations

import json
from pathlib import Path

from .base import InputAdapter, AdapterError
from .ipfix import IPFIXAdapter
from .jsonl import JSONLAdapter
from .netflow import NetFlowAdapter, NetFlowVersionError
from .pcap import PCAPAdapter
from .sflow import SFlowAdapter
from .suricata import SuricataEVEAdapter
from .zeek import KNOWN_LOG_TYPES, ZEEK_TEXT_SUFFIXES, ZeekAdapter

DEFAULT_SOURCE_IDS = {
    "jsonl": "jsonl-replay",
    "pcap": "pcap-replay",
    "netflow": "netflow-replay",
    "ipfix": "ipfix-replay",
    "sflow": "sflow-replay",
    "zeek": "zeek-replay",
    "suricata": "suricata-eve",
}

PCAP_SUFFIXES = (".pcap", ".cap", ".pcapng")
NETFLOW_SUFFIXES = (".nf", ".netflow", ".nfv5", ".nfv9")
IPFIX_SUFFIXES = (".ipfix", ".nfv10")
SFLOW_SUFFIXES = (".sflow", ".sf")


def _sniff_binary_format(path: Path) -> str | None:
    """Detect a passive binary capture/export format from its local file magic."""
    if not path.is_file():
        return None
    try:
        with path.open("rb") as handle:
            prefix = handle.read(16)
    except OSError:
        return None
    if len(prefix) < 4:
        return None
    if prefix[:4] in (
        b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
        b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d",
        b"\x0a\x0d\x0d\x0a",
    ):
        return "pcap"
    # sFlow v5 datagrams begin with a 32-bit version number 5 followed by an
    # address type of 1 (IPv4) or 2 (IPv6).
    if prefix[:4] == b"\x00\x00\x00\x05" and len(prefix) >= 8:
        address_type = int.from_bytes(prefix[4:8], "big")
        if address_type in (1, 2):
            return "sflow"
    version = int.from_bytes(prefix[:2], "big")
    if version == 5 or version == 9:
        return "netflow"
    if version == 10:
        return "ipfix"
    return None


def _sniff_text_format(path: Path) -> str | None:
    """Detect Zeek TSV/JSON logs from a small local text prefix."""
    if not path.is_file():
        return None
    try:
        with path.open("rb") as handle:
            prefix = handle.read(8192)
    except OSError:
        return None
    text = prefix.decode("utf-8", errors="replace").lstrip("\ufeff")
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped:
            continue
        if stripped.startswith("#separator") or stripped.startswith("#fields"):
            return "zeek"
        if stripped.startswith("{"):
            try:
                record = json.loads(stripped)
            except json.JSONDecodeError:
                return None
            if isinstance(record, dict):
                declared = str(record.get("_path") or "").lower()
                if declared in KNOWN_LOG_TYPES:
                    return "zeek"
                eve_type = str(record.get("event_type") or "").lower()
                if eve_type in ("alert", "tls", "flow", "dns") and (
                    "dest_ip" in record or "proto" in record or isinstance(record.get("alert"), dict)
                ):
                    return "suricata"
            return None
        return None
    return None


def detect_adapter_format(path: str | Path) -> str:
    candidate = Path(path)
    suffix = candidate.suffix.lower()
    if suffix in PCAP_SUFFIXES:
        return "pcap"
    if suffix in IPFIX_SUFFIXES:
        return "ipfix"
    if suffix in SFLOW_SUFFIXES:
        return "sflow"
    if suffix in NETFLOW_SUFFIXES:
        # A .nf file containing IPFIX version 10 should route to IPFIX.
        sniffed = _sniff_binary_format(candidate)
        if sniffed in ("ipfix", "netflow", "pcap", "sflow"):
            return sniffed
        return "netflow"
    if suffix in ZEEK_TEXT_SUFFIXES:
        sniffed = _sniff_binary_format(candidate)
        if sniffed is not None:
            return sniffed
        return "zeek"
    sniffed = _sniff_binary_format(candidate)
    if sniffed is not None:
        return sniffed
    text_format = _sniff_text_format(candidate)
    if text_format is not None:
        return text_format
    return "jsonl"


def create_adapter(
    path: str | Path,
    *,
    format: str = "auto",
    source_id: str | None = None,
    base_epoch: float | None = None,
) -> InputAdapter:
    """Build a passive local-file adapter without opening any network sockets."""
    normalized = (format or "auto").lower()
    if normalized == "auto":
        normalized = detect_adapter_format(path)
    resolved_source_id = source_id or DEFAULT_SOURCE_IDS.get(normalized, "adapter-replay")
    if normalized == "jsonl":
        return JSONLAdapter(path, source_id=resolved_source_id)
    if normalized == "pcap":
        return PCAPAdapter(path, source_id=resolved_source_id)
    if normalized == "netflow":
        return NetFlowAdapter(path, source_id=resolved_source_id)
    if normalized == "ipfix":
        return IPFIXAdapter(path, source_id=resolved_source_id)
    if normalized == "sflow":
        return SFlowAdapter(
            path, source_id=resolved_source_id, base_epoch=base_epoch
        )
    if normalized == "zeek":
        return ZeekAdapter(path, source_id=resolved_source_id)
    if normalized == "suricata":
        return SuricataEVEAdapter(path, source_id=resolved_source_id)
    raise ValueError(
        f"unsupported adapter format {format!r}; "
        "choose auto, jsonl, pcap (classic PCAP or pcapng), netflow, ipfix, sflow, zeek, or suricata"
    )


__all__ = [
    "InputAdapter",
    "AdapterError",
    "JSONLAdapter",
    "PCAPAdapter",
    "NetFlowAdapter",
    "NetFlowVersionError",
    "IPFIXAdapter",
    "SFlowAdapter",
    "ZeekAdapter",
    "SuricataEVEAdapter",
    "create_adapter",
    "detect_adapter_format",
]
