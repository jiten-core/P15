"""Read-only Suricata ``eve.json`` metadata and signature-alert adapter.

Extracts ``flow``, ``dns``, ``tls``, and ``alert`` metadata only. Payload bytes
(``payload``, ``payload_printable``, ``packet``, ``http_body``) are explicitly
discarded and never retained.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterator

from .base import AdapterError, InputAdapter

_SURICATA_EVENT_TYPES = frozenset({"flow", "dns", "tls", "alert"})


def _map_signature_to_threat_class(signature: str, category: str) -> str:
    text = f"{signature} {category}".lower()
    if any(tok in text for tok in ("ddos", "dos", "syn flood", "amplif", "denial of service")):
        return "ddos"
    if any(tok in text for tok in ("scan", "nmap", "recon", "sweep", "information leak")):
        return "reconnaissance"
    if any(tok in text for tok in ("beacon", "c2", "command and control", "botnet", "trojan")):
        return "c2_beaconing"
    if any(tok in text for tok in ("dns tunnel", "dga", "exfil dns", "txt query")):
        return "dga_dns_tunnelling"
    if any(tok in text for tok in ("tls", "ja3", "ja4", "ssl", "quic", "encrypted")):
        return "encrypted_session_anomaly"
    if any(tok in text for tok in ("exfil", "data leak", "upload")):
        return "data_exfiltration"
    return "reconnaissance"


def _map_suricata_severity(value: Any) -> str:
    try:
        num = int(value)
    except (TypeError, ValueError):
        return "medium"
    if num <= 1:
        return "high"
    if num == 2:
        return "medium"
    return "low"


def suricata_eve_to_event(record: dict[str, Any], *, source_id: str = "suricata-eve") -> dict[str, Any] | None:
    """Convert one Suricata ``eve.json`` object to a metadata-only event dict."""
    if not isinstance(record, dict):
        return None
    event_type = str(record.get("event_type") or "").lower()
    if event_type not in _SURICATA_EVENT_TYPES:
        return None
    timestamp = record.get("timestamp")
    if not timestamp:
        return None
    flow_id = str(record.get("flow_id") or f"eve-{event_type}-{record.get('src_ip', '')}-{record.get('src_port', '')}")
    out: dict[str, Any] = {
        "timestamp": str(timestamp),
        "flow_id": flow_id,
        "src_ip": record.get("src_ip"),
        "dst_ip": record.get("dest_ip") or record.get("dst_ip"),
        "src_port": record.get("src_port"),
        "dst_port": record.get("dest_port") or record.get("dst_port"),
        "protocol": str(record.get("proto") or record.get("protocol") or "").upper() or None,
        "event_type": "dns" if event_type == "dns" else "flow",
        "source_id": source_id,
    }
    flow = record.get("flow") if isinstance(record.get("flow"), dict) else None
    if flow is not None:
        out["bytes_out"] = flow.get("bytes_toserver")
        out["bytes_in"] = flow.get("bytes_toclient")
        pkts_srv = flow.get("pkts_toserver")
        pkts_cli = flow.get("pkts_toclient")
        if pkts_srv is not None or pkts_cli is not None:
            out["packets"] = int(pkts_srv or 0) + int(pkts_cli or 0)
    dns = record.get("dns") if isinstance(record.get("dns"), dict) else None
    if dns is not None:
        out["query_name"] = dns.get("rrname") or dns.get("query_name")
        out["record_type"] = dns.get("rrtype") or dns.get("record_type")
    tls = record.get("tls") if isinstance(record.get("tls"), dict) else None
    if tls is not None:
        ja3 = tls.get("ja3") if isinstance(tls.get("ja3"), dict) else {}
        ja3s = tls.get("ja3s") if isinstance(tls.get("ja3s"), dict) else {}
        out["tls_fingerprint"] = ja3.get("hash") or tls.get("fingerprint")
        out["tls_ja3s"] = ja3s.get("hash")
        out["tls_ja4"] = tls.get("ja4")
        out["tls_version"] = tls.get("version")
        out["tls_sni"] = tls.get("sni")
    return out


def suricata_eve_to_alert(record: dict[str, Any], *, source_id: str = "suricata-eve") -> dict[str, Any] | None:
    """Convert a Suricata ``eve.json`` alert record to DiodeGuard's alert schema."""
    if not isinstance(record, dict) or str(record.get("event_type") or "").lower() != "alert":
        return None
    alert_obj = record.get("alert") if isinstance(record.get("alert"), dict) else {}
    sig = str(alert_obj.get("signature") or "Suricata signature alert")
    cat = str(alert_obj.get("category") or "")
    threat_class = _map_signature_to_threat_class(sig, cat)
    severity = _map_suricata_severity(alert_obj.get("severity"))
    timestamp = str(record.get("timestamp") or "")
    if not timestamp:
        return None
    dst_ip = record.get("dest_ip") or record.get("dst_ip")
    flow_id = str(record.get("flow_id") or f"eve-alert-{record.get('src_ip', '')}-{dst_ip or ''}")
    return {
        "timestamp": timestamp,
        "flow_id": flow_id,
        "threat_class": threat_class,
        "confidence": 0.85 if severity == "high" else (0.72 if severity == "medium" else 0.55),
        "severity": severity,
        "evidence_features": {
            "sensor": "suricata",
            "signature": sig,
            "category": cat,
            "metadata_only": True,
            "payload_decrypted": False,
        },
        "model_version": "suricata-eve-v1",
        "explanation": f"Passive Suricata signature matched: {sig}.",
        "schema_version": "1.0",
        "detector_id": "suricata.eve_signature",
        "source_id": source_id,
        "src_ip": record.get("src_ip"),
        "dst_ip": dst_ip,
        "confidence_semantics": "signature_rule_match",
    }


def load_suricata_alerts(path: str | Path, *, source_id: str = "suricata-eve") -> list[dict[str, Any]]:
    """Load passive Suricata alert records from a local ``eve.json`` file."""
    target = Path(path)
    if not target.is_file():
        return []
    alerts: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        converted = suricata_eve_to_alert(obj, source_id=source_id)
        if converted is not None:
            alerts.append(converted)
    return alerts


class SuricataEVEAdapter(InputAdapter):
    """Read-only adapter for local Suricata ``eve.json`` exports."""

    def __init__(self, path: str | Path, *, source_id: str = "suricata-eve"):
        self.path = Path(path)
        self.source_id = source_id
        self.parse_errors = 0
        self.skipped_events = 0

    def iter_events(self) -> Iterator[dict[str, Any]]:
        if not self.path.exists():
            raise AdapterError(f"Suricata EVE file does not exist: {self.path}")
        with self.path.open("r", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                stripped = line.strip()
                if not stripped:
                    continue
                try:
                    record = json.loads(stripped)
                except json.JSONDecodeError:
                    self.parse_errors += 1
                    continue
                event = suricata_eve_to_event(record, source_id=self.source_id)
                if event is None:
                    self.skipped_events += 1
                    continue
                yield event
