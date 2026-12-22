from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
import hashlib
import json
from typing import Any

SCHEMA_VERSION = "1.0"

VALID_SEVERITIES = ("low", "medium", "high", "critical")
THREAT_CLASSES = (
    "ddos",
    "reconnaissance",
    "c2_beaconing",
    "dga_dns_tunnelling",
    "encrypted_session_anomaly",
    "data_exfiltration",
)

CONFIDENCE_SEMANTICS = "heuristic_score_uncalibrated"

MITRE_ATTACK: dict[str, str] = {
    "ddos": "T1498",
    "reconnaissance": "T1046",
    "c2_beaconing": "T1071",
    "dga_dns_tunnelling": "T1568.002",
    "encrypted_session_anomaly": "T1573",
    "data_exfiltration": "T1048",
}


class EventValidationError(ValueError):
    """Raised when an input record cannot be normalized safely."""


def parse_timestamp(value: Any) -> float:
    """Parse an ISO-8601 timestamp string or finite Unix epoch number into UTC epoch seconds."""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        epoch = float(value)
        if epoch != epoch or epoch in (float("inf"), float("-inf")):
            raise EventValidationError(f"invalid timestamp: {value!r}")
        if epoch < 0:
            raise EventValidationError(f"timestamp must be non-negative: {value!r}")
        return epoch
    if not isinstance(value, str) or not value.strip():
        raise EventValidationError("timestamp is required and must be an ISO-8601 string")
    text = value.strip()
    if text.endswith("Z") or text.endswith("z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError as exc:
        raise EventValidationError(f"invalid timestamp: {value!r}") from exc
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def format_epoch(value: float | None) -> str | None:
    if value is None:
        return None
    return datetime.fromtimestamp(value, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _optional_number(
    raw: dict[str, Any],
    key: str,
    *,
    integer: bool = False,
    min_value: float | None = None,
    max_value: float | None = None,
) -> Any:
    value = raw.get(key)
    if value is None or value == "":
        return None
    if isinstance(value, bool):
        raise EventValidationError(f"{key} must be numeric, not boolean")
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise EventValidationError(f"{key} must be numeric") from exc
    if number != number or number in (float("inf"), float("-inf")):
        raise EventValidationError(f"{key} must be finite")
    if min_value is not None and number < min_value:
        raise EventValidationError(f"{key} must be >= {min_value}")
    if max_value is not None and number > max_value:
        raise EventValidationError(f"{key} must be <= {max_value}")
    return int(number) if integer else number


def _optional_bool(raw: dict[str, Any], key: str) -> bool | None:
    value = raw.get(key)
    if value is None:
        return None
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in ("true", "1", "yes"):
            return True
        if lowered in ("false", "0", "no"):
            return False
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    raise EventValidationError(f"{key} must be boolean")


def _optional_text(raw: dict[str, Any], key: str) -> str | None:
    value = raw.get(key)
    if value is None:
        return None
    if not isinstance(value, str):
        value = str(value)
    if any(ch in value for ch in ("\r", "\n", "\x00")):
        raise EventValidationError(f"{key} contains disallowed control characters")
    return value if value != "" else None


@dataclass
class NormalizedEvent:
    """Validated passive metadata record.

    Missing source fields are kept as ``None`` instead of being coerced to zero.
    """

    timestamp: str
    flow_id: str
    epoch: float
    src_ip: str | None = None
    dst_ip: str | None = None
    src_port: int | None = None
    dst_port: int | None = None
    protocol: str | None = None
    packets: int | None = None
    bytes_in: float | None = None
    bytes_out: float | None = None
    duration_ms: float | None = None
    direction: str | None = None
    event_type: str = "flow"
    query_name: str | None = None
    record_type: str | None = None
    tls_fingerprint: str | None = None
    tls_ja4: str | None = None
    tls_ja3s: str | None = None
    tls_version: str | None = None
    tls_sni: str | None = None
    tls_fingerprint_rare: bool | None = None
    quic_version: str | None = None
    quic_packet_type: str | None = None
    quic_dcid_len: int | None = None
    tcp_flags: str | None = None
    syn: bool | None = None
    connection_outcome: str | None = None
    packet_sizes: list[float] | None = None
    dns: dict[str, Any] | None = None
    tls: dict[str, Any] | None = None
    source_id: str | None = None
    raw_fields: tuple[str, ...] = field(default_factory=tuple)

    def get(self, key: str, default: Any = None) -> Any:
        """Dict-like access kept for detectors/features that accept mappings."""
        return getattr(self, key, default)

    @property
    def missing_fields(self) -> list[str]:
        keys = (
            "src_ip", "dst_ip", "src_port", "dst_port", "protocol", "packets",
            "bytes_in", "bytes_out", "duration_ms", "direction",
        )
        missing = [name for name in keys if getattr(self, name) is None]
        if self.event_type == "dns":
            missing.extend(name for name in ("query_name", "record_type") if getattr(self, name) is None)
        if self.tls_fingerprint is not None and self.tls_version is None:
            missing.append("tls_version")
        return missing

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def normalize_event(raw: dict[str, Any], *, source_id: str | None = None) -> NormalizedEvent:
    if not isinstance(raw, dict):
        raise EventValidationError("event must be a JSON object")
    if "timestamp" not in raw:
        raise EventValidationError("Each event requires timestamp and flow_id")
    if "flow_id" not in raw or raw.get("flow_id") in (None, ""):
        raise EventValidationError("Each event requires timestamp and flow_id")

    raw_ts = raw["timestamp"]
    epoch = parse_timestamp(raw_ts)
    timestamp = (
        format_epoch(epoch) or ""
        if isinstance(raw_ts, (int, float)) and not isinstance(raw_ts, bool)
        else str(raw_ts).strip()
    )
    flow_id = str(raw["flow_id"])

    dns_block = raw.get("dns") if isinstance(raw.get("dns"), dict) else None
    tls_block = raw.get("tls") if isinstance(raw.get("tls"), dict) else None

    query_name = _optional_text(raw, "query_name")
    if query_name is None and dns_block is not None:
        query_name = _optional_text(dns_block, "query_name") or _optional_text(dns_block, "name")
    record_type = _optional_text(raw, "record_type")
    if record_type is None and dns_block is not None:
        record_type = _optional_text(dns_block, "record_type")
    if record_type is not None:
        record_type = record_type.upper()

    tls_fingerprint = _optional_text(raw, "tls_fingerprint")
    if tls_fingerprint is None and tls_block is not None:
        tls_fingerprint = _optional_text(tls_block, "fingerprint")
    tls_ja4 = _optional_text(raw, "tls_ja4")
    if tls_ja4 is None and tls_block is not None:
        tls_ja4 = _optional_text(tls_block, "ja4")
    tls_ja3s = _optional_text(raw, "tls_ja3s")
    if tls_ja3s is None and tls_block is not None:
        tls_ja3s = _optional_text(tls_block, "ja3s")
    tls_version = _optional_text(raw, "tls_version")
    if tls_version is None and tls_block is not None:
        tls_version = _optional_text(tls_block, "version")
    rare = _optional_bool(raw, "tls_fingerprint_rare")
    if rare is None and tls_block is not None:
        rare = _optional_bool(tls_block, "fingerprint_rare")

    tcp_flags = _optional_text(raw, "tcp_flags")
    syn = _optional_bool(raw, "syn")
    if syn is None and tcp_flags is not None:
        syn = "SYN" in tcp_flags.upper()

    packet_sizes_raw = raw.get("packet_sizes")
    packet_sizes: list[float] | None = None
    if packet_sizes_raw is not None:
        if not isinstance(packet_sizes_raw, (list, tuple)):
            raise EventValidationError("packet_sizes must be a list of numbers")
        packet_sizes = []
        for value in packet_sizes_raw:
            number = float(value)
            if number < 0:
                raise EventValidationError("packet_sizes must be non-negative")
            packet_sizes.append(number)

    event_type = _optional_text(raw, "event_type")
    if event_type is None:
        event_type = "dns" if query_name is not None else "flow"
    event_type = event_type.lower()

    return NormalizedEvent(
        timestamp=timestamp,
        flow_id=flow_id,
        epoch=epoch,
        src_ip=_optional_text(raw, "src_ip"),
        dst_ip=_optional_text(raw, "dst_ip"),
        src_port=_optional_number(raw, "src_port", integer=True, min_value=0, max_value=65535),
        dst_port=_optional_number(raw, "dst_port", integer=True, min_value=0, max_value=65535),
        protocol=_optional_text(raw, "protocol"),
        packets=_optional_number(raw, "packets", integer=True, min_value=0),
        bytes_in=_optional_number(raw, "bytes_in", min_value=0),
        bytes_out=_optional_number(raw, "bytes_out", min_value=0),
        duration_ms=_optional_number(raw, "duration_ms", min_value=0),
        direction=_optional_text(raw, "direction"),
        event_type=event_type,
        query_name=query_name,
        record_type=record_type,
        tls_fingerprint=tls_fingerprint,
        tls_ja4=tls_ja4,
        tls_ja3s=tls_ja3s,
        tls_version=tls_version,
        tls_sni=_optional_text(raw, "tls_sni") or (tls_block.get("sni") if tls_block else None),
        tls_fingerprint_rare=rare,
        quic_version=_optional_text(raw, "quic_version"),
        quic_packet_type=_optional_text(raw, "quic_packet_type"),
        quic_dcid_len=_optional_number(raw, "quic_dcid_len", integer=True),
        tcp_flags=tcp_flags,
        syn=syn,
        connection_outcome=_optional_text(raw, "connection_outcome"),
        packet_sizes=packet_sizes,
        dns=dns_block,
        tls=tls_block,
        source_id=_optional_text(raw, "source_id") or source_id,
        raw_fields=tuple(sorted(raw.keys())),
    )


def make_deduplication_key(detector_id: str, threat_class: str, src_ip: str | None, dst_ip: str | None) -> str:
    payload = "|".join((detector_id, threat_class, src_ip or "", dst_ip or ""))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:24]


@dataclass
class Alert:
    timestamp: str
    flow_id: str
    threat_class: str
    confidence: float
    severity: str
    evidence_features: dict[str, Any]
    model_version: str
    explanation: str
    schema_version: str = SCHEMA_VERSION
    detector_id: str = ""
    source_id: str = "jsonl-replay"
    first_seen: str | None = None
    last_seen: str | None = None
    deduplication_key: str = ""
    deduplication_status: str = "new"
    confidence_semantics: str = CONFIDENCE_SEMANTICS
    missing_fields: list[str] = field(default_factory=list)
    src_ip: str | None = None
    dst_ip: str | None = None
    mitre_attack: str | None = None

    def __post_init__(self) -> None:
        if self.mitre_attack is None:
            self.mitre_attack = MITRE_ATTACK.get(self.threat_class)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def alert_schema_errors(alert: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    required = (
        "timestamp", "flow_id", "threat_class", "confidence", "severity",
        "evidence_features", "model_version", "explanation",
    )
    for key in required:
        if key not in alert:
            errors.append(f"missing required field: {key}")
    for key in ("timestamp", "flow_id", "threat_class", "severity", "model_version", "explanation"):
        if key in alert and (not isinstance(alert[key], str) or not alert[key]):
            errors.append(f"{key} must be a non-empty string")
    if "threat_class" in alert and alert["threat_class"] not in THREAT_CLASSES:
        errors.append(f"unknown threat_class: {alert['threat_class']!r}")
    if "severity" in alert and alert["severity"] not in VALID_SEVERITIES:
        errors.append(f"unknown severity: {alert['severity']!r}")
    confidence = alert.get("confidence")
    if isinstance(confidence, bool) or not isinstance(confidence, (int, float)):
        errors.append("confidence must be numeric")
    elif not 0.0 <= float(confidence) <= 1.0:
        errors.append("confidence must be between 0 and 1")
    if "evidence_features" in alert and not isinstance(alert["evidence_features"], dict):
        errors.append("evidence_features must be an object")
    if "schema_version" in alert and alert["schema_version"] != SCHEMA_VERSION:
        errors.append(f"unexpected schema_version: {alert['schema_version']!r}")
    return errors


def validate_alert(alert: dict[str, Any]) -> None:
    errors = alert_schema_errors(alert)
    if errors:
        raise ValueError("invalid alert: " + "; ".join(errors))


def alert_to_json(alert: dict[str, Any]) -> str:
    validate_alert(alert)
    return json.dumps(alert, sort_keys=True)
