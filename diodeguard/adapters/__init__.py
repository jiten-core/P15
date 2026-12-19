from __future__ import annotations

from pathlib import Path

from .base import InputAdapter, AdapterError
from .ipfix import IPFIXAdapter
from .jsonl import JSONLAdapter
from .netflow import NetFlowAdapter, NetFlowVersionError
from .pcap import PCAPAdapter
from .sflow import SFlowAdapter

DEFAULT_SOURCE_IDS = {
    "jsonl": "jsonl-replay",
    "pcap": "pcap-replay",
    "netflow": "netflow-replay",
    "ipfix": "ipfix-replay",
    "sflow": "sflow-replay",
}

PCAP_SUFFIXES = (".pcap", ".cap")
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
    sniffed = _sniff_binary_format(candidate)
    if sniffed is not None:
        return sniffed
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
    raise ValueError(
        f"unsupported adapter format {format!r}; "
        "choose auto, jsonl, pcap, netflow, ipfix, or sflow"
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
    "create_adapter",
    "detect_adapter_format",
]
