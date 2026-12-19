from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Iterator

from .base import AdapterError, InputAdapter

ZEEK_TEXT_SUFFIXES = (".log", ".zeek")
SUPPORTED_LOG_TYPES = {"conn", "dns", "ssl"}
KNOWN_LOG_TYPES = {
    "conn", "dns", "ssl", "http", "files", "weird", "notice", "x509",
    "smtp", "ssh", "ftp", "irc", "dhcp", "radius", "ntlm", "kerberos",
    "snmp", "tunnel", "dpd", "capture_loss", "stats", "known_hosts",
    "known_services", "software", "syslog", "pe", "modbus", "dce_rpc",
    "rfb", "socks", "mqtt", "rdp", "ldap", "mysql", "postgresql",
}

_CONN_STATE_OUTCOMES = {
    "S0": "failed",
    "REJ": "rejected",
    "RSTO": "failed",
    "RSTR": "reset",
    "RSTOS0": "failed",
    "RSTRH": "reset",
    "SH": "success",
    "S1": "success",
    "S2": "success",
    "S3": "success",
    "SF": "success",
    "OTH": "other",
}

_TLS_VERSIONS = {
    "TLSv10": "TLS1.0",
    "TLSv11": "TLS1.1",
    "TLSv12": "TLS1.2",
    "TLSv13": "TLS1.3",
    "TLSv1": "TLS1.0",
    "SSLv2": "SSL2.0",
    "SSLv3": "SSL3.0",
    "0x0301": "TLS1.0",
    "0x0302": "TLS1.1",
    "0x0303": "TLS1.2",
    "0x0304": "TLS1.3",
}


@dataclass
class ZeekParseState:
    """Serializable TSV header state so a spool tail can resume mid-file."""

    path: str | None = None
    separator: str = "\t"
    set_separator: str = ","
    empty_field: str = "(empty)"
    unset_field: str = "-"
    fields: list[str] = field(default_factory=list)
    types: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "path": self.path,
            "separator": self.separator,
            "set_separator": self.set_separator,
            "empty_field": self.empty_field,
            "unset_field": self.unset_field,
            "fields": list(self.fields),
            "types": list(self.types),
        }

    @classmethod
    def from_dict(cls, payload: dict[str, Any] | None) -> "ZeekParseState":
        if not isinstance(payload, dict):
            return cls()
        return cls(
            path=str(payload["path"]) if payload.get("path") else None,
            separator=_decode_escapes(str(payload.get("separator", "\t"))) or "\t",
            set_separator=_decode_escapes(str(payload.get("set_separator", ","))) or ",",
            empty_field=str(payload.get("empty_field", "(empty)")),
            unset_field=str(payload.get("unset_field", "-")),
            fields=[str(item) for item in (payload.get("fields") or [])],
            types=[str(item) for item in (payload.get("types") or [])],
        )


def _decode_escapes(value: str) -> str:
    """Decode Zeek's ``\\xNN`` and backslash escapes without interpreting payloads."""
    if not value or "\\" not in value:
        return value
    out: list[str] = []
    index = 0
    while index < len(value):
        char = value[index]
        if char == "\\" and index + 1 < len(value):
            marker = value[index + 1]
            if marker == "x" and index + 3 < len(value):
                digits = value[index + 2:index + 4]
                try:
                    out.append(chr(int(digits, 16)))
                    index += 4
                    continue
                except ValueError:
                    pass
            if marker in ("\\", "/"):
                out.append(marker)
                index += 2
                continue
            if marker == "n":
                out.append("\n")
                index += 2
                continue
            if marker == "r":
                out.append("\r")
                index += 2
                continue
            if marker == "t":
                out.append("\t")
                index += 2
                continue
        out.append(char)
        index += 1
    return "".join(out)


def _iso_from_epoch(epoch: float) -> str:
    stamp = datetime.fromtimestamp(float(epoch), tz=timezone.utc)
    return stamp.strftime("%Y-%m-%dT%H:%M:%S") + f".{stamp.microsecond // 1000:03d}Z"


def _timestamp_value(value: Any) -> str:
    if value is None:
        raise ValueError("Zeek record is missing ts")
    text = str(value).strip()
    if not text or text == "-":
        raise ValueError("Zeek record has an empty ts")
    try:
        return _iso_from_epoch(float(text))
    except (TypeError, ValueError, OverflowError, OSError):
        pass
    try:
        from ..schema import parse_timestamp
        return _iso_from_epoch(parse_timestamp(text))
    except Exception as exc:  # noqa: BLE001 - normalize into a parser error
        raise ValueError(f"invalid Zeek ts {text!r}") from exc


def _number(value: Any, *, integer: bool = False) -> float | int | None:
    if value is None:
        return None
    if isinstance(value, str):
        text = value.strip()
        if text in ("", "-", "(empty)"):
            return None
        value = text
    try:
        number = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"invalid numeric Zeek field {value!r}") from exc
    if number != number or number in (float("inf"), float("-inf")):
        raise ValueError(f"non-finite numeric Zeek field {value!r}")
    return int(number) if integer else number


def _text(value: Any) -> str | None:
    if value is None:
        return None
    text = str(value)
    if text in ("", "-", "(empty)"):
        return None
    return text


def _record_value(record: dict[str, Any], *keys: str) -> Any:
    for key in keys:
        if key in record and record[key] not in (None, "", "-", "(empty)"):
            return record[key]
    nested = record.get("id")
    if isinstance(nested, dict):
        for key in keys:
            if key.startswith("id."):
                short = key[3:]
                if short in nested and nested[short] not in (None, "", "-", "(empty)"):
                    return nested[short]
    return None


class ZeekLogParser:
    """Parse Zeek TSV or JSON log lines into DiodeGuard metadata events.

    Supported log types are ``conn``, ``dns`` and ``ssl``. Other Zeek log
    types are counted as skipped rather than guessed. The parser only reads
    exported metadata fields; no packet payload is reconstructed or retained.
    """

    def __init__(
        self,
        *,
        source_id: str = "zeek-replay",
        state: ZeekParseState | None = None,
    ):
        self.source_id = source_id
        self.state = state or ZeekParseState()
        self.records_seen = 0
        self.events_emitted = 0
        self.skipped_records = 0
        self.skipped_log_types: dict[str, int] = {}
        self.parse_errors = 0
        self.last_error: str | None = None

    # ---------------------------------------------------------------- headers
    def _parse_header(self, line: str) -> None:
        body = line[1:]
        index = 0
        while index < len(body) and body[index] not in " \t":
            index += 1
        key = body[:index].strip().lower()
        value = body[index:].lstrip(" \t").rstrip("\r\n")
        if not key:
            return
        if key == "separator":
            self.state.separator = _decode_escapes(value) or "\t"
        elif key == "set_separator":
            self.state.set_separator = _decode_escapes(value) or ","
        elif key == "empty_field":
            self.state.empty_field = _decode_escapes(value) or "(empty)"
        elif key == "unset_field":
            self.state.unset_field = _decode_escapes(value) or "-"
        elif key == "path":
            self.state.path = value.strip() or None
        elif key == "fields":
            self.state.fields = [
                _decode_escapes(item) for item in value.split(self.state.separator)
            ]
        elif key == "types":
            self.state.types = [
                _decode_escapes(item) for item in value.split(self.state.separator)
            ]

    # -------------------------------------------------------------- log type
    def _log_type(self, record: dict[str, Any]) -> str | None:
        declared = _text(record.get("_path")) or self.state.path
        if declared:
            lowered = declared.lower()
            if lowered in SUPPORTED_LOG_TYPES:
                return lowered
            if lowered in KNOWN_LOG_TYPES:
                self.skipped_records += 1
                self.skipped_log_types[lowered] = self.skipped_log_types.get(lowered, 0) + 1
                return None
            return lowered
        fields = set(self.state.fields) | set(record.keys())
        if "query" in fields and ("qtype_name" in fields or "qtype" in fields):
            return "dns"
        if any(name in fields for name in ("ja3", "server_name", "version", "cipher")):
            return "ssl"
        if "conn_state" in fields or "orig_bytes" in fields or "orig_pkts" in fields:
            return "conn"
        if any(name.startswith("id.") for name in fields):
            return "conn"
        return None

    # ------------------------------------------------------------- normalize
    def _normalize(self, record: dict[str, Any], log_type: str, index: int) -> dict[str, Any] | None:
        if log_type not in SUPPORTED_LOG_TYPES:
            self.skipped_records += 1
            self.skipped_log_types[log_type] = self.skipped_log_types.get(log_type, 0) + 1
            return None
        timestamp = _timestamp_value(record.get("ts"))
        flow_id = _text(record.get("uid")) or f"zeek-{log_type}-{index:08d}"
        src_ip = _text(_record_value(record, "id.orig_h"))
        dst_ip = _text(_record_value(record, "id.resp_h"))
        src_port = _number(_record_value(record, "id.orig_p"), integer=True)
        dst_port = _number(_record_value(record, "id.resp_p"), integer=True)
        protocol = _text(record.get("proto"))
        if protocol is not None:
            protocol = protocol.upper()

        event: dict[str, Any] = {
            "timestamp": timestamp,
            "flow_id": flow_id,
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "src_port": src_port,
            "dst_port": dst_port,
            "protocol": protocol,
            "direction": "observed",
            "source_id": self.source_id,
        }

        if log_type == "conn":
            event.update({
                "event_type": "flow",
                "bytes_out": _number(record.get("orig_bytes")),
                "bytes_in": _number(record.get("resp_bytes")),
                "duration_ms": _number(record.get("duration"), integer=False) * 1000
                if record.get("duration") not in (None, "", "-") else None,
            })
            if event["bytes_out"] is None:
                event["bytes_out"] = _number(record.get("orig_ip_bytes"))
            if event["bytes_in"] is None:
                event["bytes_in"] = _number(record.get("resp_ip_bytes"))
            orig_pkts = _number(record.get("orig_pkts"), integer=True)
            resp_pkts = _number(record.get("resp_pkts"), integer=True)
            if orig_pkts is not None or resp_pkts is not None:
                event["packets"] = int(orig_pkts or 0) + int(resp_pkts or 0)
            state = _text(record.get("conn_state"))
            if state is not None:
                event["connection_outcome"] = _CONN_STATE_OUTCOMES.get(state.upper(), "other")
        elif log_type == "dns":
            event.update({
                "event_type": "dns",
                "query_name": _text(record.get("query")),
                "record_type": _text(record.get("qtype_name")),
                "bytes_out": _number(record.get("orig_bytes")),
                "bytes_in": _number(record.get("resp_bytes")),
            })
            if event["record_type"] is None:
                event["record_type"] = _text(record.get("qtype"))
            if event["record_type"] is not None:
                event["record_type"] = str(event["record_type"]).upper()
        elif log_type == "ssl":
            version = _text(record.get("version"))
            event.update({
                "event_type": "flow",
                "tls_fingerprint": _text(record.get("ja3")),
                "tls_version": _TLS_VERSIONS.get(version, version) if version else None,
                "tls_sni": _text(record.get("server_name")),
                "bytes_out": _number(record.get("orig_bytes")),
                "bytes_in": _number(record.get("resp_bytes")),
            })
            duration = _number(record.get("duration"))
            if duration is not None:
                event["duration_ms"] = duration * 1000
        return event

    # ------------------------------------------------------------------ feed
    def feed_line(self, line: str) -> list[dict[str, Any]]:
        text = line.rstrip("\r\n")
        if not text:
            return []
        if text.startswith("#"):
            self._parse_header(text)
            return []
        stripped = text.lstrip()
        if stripped.startswith("{"):
            try:
                record = json.loads(text)
            except json.JSONDecodeError as exc:
                self.parse_errors += 1
                self.last_error = f"malformed Zeek JSON line: {exc}"
                return []
            if not isinstance(record, dict):
                self.parse_errors += 1
                self.last_error = "Zeek JSON line is not an object"
                return []
            self.records_seen += 1
            log_type = self._log_type(record)
            if log_type is None:
                return []
            try:
                event = self._normalize(record, log_type, self.records_seen)
            except (TypeError, ValueError) as exc:
                self.parse_errors += 1
                self.last_error = str(exc)
                return []
            if event is None:
                return []
            self.events_emitted += 1
            return [event]

        if not self.state.fields:
            self.parse_errors += 1
            self.last_error = "Zeek TSV data line encountered before #fields header"
            return []
        parts = text.split(self.state.separator)
        if len(parts) != len(self.state.fields):
            self.parse_errors += 1
            self.last_error = (
                f"Zeek TSV field count {len(parts)} != expected {len(self.state.fields)}"
            )
            return []
        record: dict[str, Any] = {}
        for name, raw in zip(self.state.fields, parts):
            if raw == self.state.unset_field:
                record[name] = None
            elif raw == self.state.empty_field:
                record[name] = ""
            else:
                record[name] = _decode_escapes(raw)
        self.records_seen += 1
        log_type = self._log_type(record)
        if log_type is None:
            return []
        try:
            event = self._normalize(record, log_type, self.records_seen)
        except (TypeError, ValueError) as exc:
            self.parse_errors += 1
            self.last_error = str(exc)
            return []
        if event is None:
            return []
        self.events_emitted += 1
        return [event]

    def state_payload(self) -> dict[str, Any]:
        return self.state.to_dict()


class ZeekAdapter(InputAdapter):
    """Passive reader for Zeek TSV or JSON logs (conn/dns/ssl metadata)."""

    mode = "replay"
    passive_only = True

    def __init__(
        self,
        source: str | Path | Iterator[str],
        *,
        source_id: str = "zeek-replay",
        state: ZeekParseState | None = None,
    ):
        super().__init__(source_id=source_id)
        self.source = source
        self.parser = ZeekLogParser(source_id=source_id, state=state)

    def _lines(self) -> Iterator[str]:
        if isinstance(self.source, (str, Path)):
            path = Path(self.source)
            if not path.exists():
                raise AdapterError(f"input file does not exist: {path}")
            with path.open("r", encoding="utf-8", errors="replace") as handle:
                for line in handle:
                    yield line
        else:
            for line in self.source:
                yield line

    def iter_events(self) -> Iterator[dict[str, Any]]:
        for line in self._lines():
            try:
                events = self.parser.feed_line(line)
            except Exception as exc:  # noqa: BLE001 - continue safely on one bad line
                self.parser.parse_errors += 1
                self.parser.last_error = str(exc)
                events = []
            for event in events:
                yield event
        self.parse_errors = self.parser.parse_errors
        self.skipped_records = self.parser.skipped_records
        self.skipped_log_types = dict(self.parser.skipped_log_types)
        self.events_emitted = self.parser.events_emitted

    @property
    def last_error(self) -> str | None:
        return self.parser.last_error

    @property
    def state(self) -> ZeekParseState:
        return self.parser.state


__all__ = [
    "ZeekAdapter",
    "ZeekLogParser",
    "ZeekParseState",
    "ZEEK_TEXT_SUFFIXES",
    "SUPPORTED_LOG_TYPES",
]
