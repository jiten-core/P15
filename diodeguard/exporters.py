from __future__ import annotations

from abc import ABC, abstractmethod
import csv
from datetime import datetime, timezone
import io
import json
from pathlib import Path
from typing import Any, Iterable

from .alerts import load_alerts
from .schema import parse_timestamp

SUPPORTED_EXPORT_FORMATS = ("cef", "ecs", "csv", "jsonl")

_SEVERITY_SCORES = {"low": 3, "medium": 5, "high": 7, "critical": 9}


def _cef_header(value: Any) -> str:
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("|", "\\|")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def _cef_extension(value: Any) -> str:
    text = "" if value is None else str(value)
    return (
        text.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace("\r", "\\r")
        .replace("\n", "\\n")
    )


def _compact(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), default=str)


def _event_time(alert: dict[str, Any]) -> str:
    timestamp = alert.get("timestamp")
    if isinstance(timestamp, str):
        try:
            return str(int(parse_timestamp(timestamp) * 1000))
        except Exception:  # noqa: BLE001 - keep the original timestamp text
            return _cef_extension(timestamp)
    return _cef_extension(timestamp)


def alert_to_cef(alert: dict[str, Any]) -> str:
    """Render one alert as a local CEF line (no network transport)."""
    threat_class = alert.get("threat_class") or "unknown"
    detector = alert.get("detector_id") or "diodeguard"
    severity = _SEVERITY_SCORES.get(str(alert.get("severity")), 5)
    evidence = alert.get("evidence_features") if isinstance(alert.get("evidence_features"), dict) else {}
    extensions = [
        f"externalId={_cef_extension(alert.get('flow_id'))}",
        f"rt={_event_time(alert)}",
        f"src={_cef_extension(alert.get('src_ip'))}",
        f"dst={_cef_extension(alert.get('dst_ip'))}",
        f"proto={_cef_extension(alert.get('protocol') or evidence.get('protocol'))}",
        f"cs1Label=ThreatClass cs1={_cef_extension(threat_class)}",
        f"cs2Label=Detector cs2={_cef_extension(detector)}",
        f"cs3Label=ConfidenceSemantics cs3={_cef_extension(alert.get('confidence_semantics'))}",
        f"cs4Label=Evidence cs4={_cef_extension(_compact(evidence))}",
        f"cs5Label=ModelVersion cs5={_cef_extension(alert.get('model_version'))}",
        f"cs6Label=SourceId cs6={_cef_extension(alert.get('source_id'))}",
        f"msg={_cef_extension(alert.get('explanation'))}",
    ]
    if "metadata_only" in evidence:
        extensions.append(f"cs7Label=MetadataOnly cs7={_cef_extension(evidence.get('metadata_only'))}")
    if "payload_decrypted" in evidence:
        extensions.append(
            f"cs8Label=PayloadDecrypted cs8={_cef_extension(evidence.get('payload_decrypted'))}"
        )
    return (
        "CEF:0|DiodeGuard|DiodeGuard|1.0|"
        f"{_cef_header(detector)}|{_cef_header(threat_class)}|{severity}|"
        + " ".join(extensions)
    )


def alert_to_ecs(alert: dict[str, Any]) -> dict[str, Any]:
    """Map one alert to a compact ECS-style JSON object (local file export)."""
    evidence = alert.get("evidence_features") if isinstance(alert.get("evidence_features"), dict) else {}
    protocol = alert.get("protocol") or evidence.get("protocol")
    source = {"ip": alert.get("src_ip")}
    destination = {"ip": alert.get("dst_ip")}
    if alert.get("src_port") is not None:
        source["port"] = alert.get("src_port")
    if alert.get("dst_port") is not None:
        destination["port"] = alert.get("dst_port")
    network: dict[str, Any] = {"protocol": protocol}
    if protocol:
        network["transport"] = str(protocol).lower()
    return {
        "@timestamp": alert.get("timestamp"),
        "event": {
            "kind": "alert",
            "category": ["network"],
            "type": ["indicator"],
            "dataset": "diodeguard.alert",
            "id": alert.get("flow_id"),
        },
        "message": alert.get("explanation"),
        "rule": {
            "id": alert.get("detector_id"),
            "name": alert.get("detector_id"),
            "version": alert.get("model_version"),
        },
        "threat": {
            "indicator": {
                "type": "network-traffic",
                "name": alert.get("threat_class"),
                "confidence": alert.get("confidence"),
                "severity": alert.get("severity"),
            }
        },
        "source": source,
        "destination": destination,
        "network": network,
        "diodeguard": {
            "threat_class": alert.get("threat_class"),
            "detector_id": alert.get("detector_id"),
            "model_version": alert.get("model_version"),
            "schema_version": alert.get("schema_version"),
            "confidence_semantics": alert.get("confidence_semantics"),
            "deduplication_key": alert.get("deduplication_key"),
            "deduplication_status": alert.get("deduplication_status"),
            "source_id": alert.get("source_id"),
            "first_seen": alert.get("first_seen"),
            "last_seen": alert.get("last_seen"),
            "missing_fields": alert.get("missing_fields"),
            "evidence": evidence,
        },
    }


CSV_COLUMNS = (
    "timestamp", "flow_id", "threat_class", "severity", "confidence",
    "detector_id", "model_version", "src_ip", "dst_ip", "src_port",
    "dst_port", "protocol", "confidence_semantics", "source_id",
    "deduplication_status", "explanation", "evidence_features",
)


def alert_to_csv_row(alert: dict[str, Any]) -> list[str]:
    row: list[str] = []
    for column in CSV_COLUMNS:
        value = alert.get(column)
        if column == "evidence_features":
            row.append(_compact(value if isinstance(value, dict) else {}))
        elif value is None:
            row.append("")
        else:
            row.append(str(value))
    return row


class AlertExporter(ABC):
    format_name = "base"

    @abstractmethod
    def header(self) -> str | None:
        raise NotImplementedError

    @abstractmethod
    def format(self, alert: dict[str, Any]) -> str:
        raise NotImplementedError


class CEFExporter(AlertExporter):
    format_name = "cef"

    def header(self) -> str | None:
        return None

    def format(self, alert: dict[str, Any]) -> str:
        return alert_to_cef(alert)


class ECSExporter(AlertExporter):
    format_name = "ecs"

    def header(self) -> str | None:
        return None

    def format(self, alert: dict[str, Any]) -> str:
        return json.dumps(alert_to_ecs(alert), sort_keys=True, separators=(",", ":"))


class CSVExporter(AlertExporter):
    format_name = "csv"

    def header(self) -> str | None:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(CSV_COLUMNS)
        return buffer.getvalue()

    def format(self, alert: dict[str, Any]) -> str:
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(alert_to_csv_row(alert))
        return buffer.getvalue()


class JSONLExporter(AlertExporter):
    format_name = "jsonl"

    def header(self) -> str | None:
        return None

    def format(self, alert: dict[str, Any]) -> str:
        return json.dumps(alert, sort_keys=True, separators=(",", ":"))


def get_exporter(format: str) -> AlertExporter:
    normalized = (format or "").lower()
    exporters = {
        "cef": CEFExporter,
        "ecs": ECSExporter,
        "csv": CSVExporter,
        "jsonl": JSONLExporter,
    }
    if normalized not in exporters:
        raise ValueError(
            f"unsupported export format {format!r}; choose {', '.join(SUPPORTED_EXPORT_FORMATS)}"
        )
    return exporters[normalized]()


def export_alerts(
    alerts: Iterable[dict[str, Any]],
    path: str | Path,
    *,
    format: str = "cef",
    append: bool = True,
) -> int:
    """Append/overwrite local SIEM-ready alert lines; never opens a socket."""
    exporter = get_exporter(format)
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    existing_size = output.stat().st_size if output.exists() else 0
    mode = "a" if append else "w"
    count = 0
    with output.open(mode, encoding="utf-8", newline="") as handle:
        if not append or existing_size == 0:
            header = exporter.header()
            if header is not None:
                handle.write(header if header.endswith("\n") else header + "\n")
        for alert in alerts:
            if not isinstance(alert, dict):
                continue
            line = exporter.format(alert)
            handle.write(line if line.endswith("\n") else line + "\n")
            count += 1
        handle.flush()
    return count


def export_alert_file(
    input_path: str | Path,
    output_path: str | Path,
    *,
    format: str = "cef",
    append: bool = False,
) -> dict[str, Any]:
    alerts = load_alerts(input_path)
    written = export_alerts(alerts, output_path, format=format, append=append)
    return {
        "input": str(input_path),
        "output": str(output_path),
        "format": format,
        "alerts_read": len(alerts),
        "alerts_written": written,
        "passive_only": True,
        "local_file_only": True,
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    }


__all__ = [
    "SUPPORTED_EXPORT_FORMATS",
    "AlertExporter",
    "CEFExporter",
    "ECSExporter",
    "CSVExporter",
    "JSONLExporter",
    "alert_to_cef",
    "alert_to_ecs",
    "alert_to_csv_row",
    "export_alerts",
    "export_alert_file",
    "get_exporter",
]
