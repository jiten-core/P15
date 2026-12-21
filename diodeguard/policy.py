"""Local enclave allowlist policy and analyst triage feedback store.

Strictly local-file and read-only toward network traffic: allowlist rules tag
matching alerts as ``suppressed_by_policy`` for auditability rather than hiding
them silently, and analyst triage labels are stored in a local JSONL file for
review and offline model retraining.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
import ipaddress
import json
from pathlib import Path
from typing import Any


VALID_TRIAGE_LABELS = (
    "open",
    "acknowledged",
    "true_positive",
    "false_positive",
    "benign_expected",
    "escalated",
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_ip(value: Any) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if not value or not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError:
        return None


@dataclass
class AllowlistPolicy:
    """Operator-maintained benign allowlist (CIDRs, domains, ports, JA4s)."""

    cidrs: tuple[str, ...] = ()
    domains: tuple[str, ...] = ()
    ports: tuple[int, ...] = ()
    ja4s: tuple[str, ...] = ()
    threat_classes: tuple[str, ...] = ()
    _networks: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = field(
        default_factory=list, init=False, repr=False
    )

    def __post_init__(self) -> None:
        nets: list[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
        for raw in self.cidrs:
            try:
                nets.append(ipaddress.ip_network(str(raw).strip(), strict=False))
            except ValueError:
                continue
        self._networks = nets

    @classmethod
    def from_dict(cls, data: dict[str, Any] | None) -> "AllowlistPolicy":
        if not isinstance(data, dict):
            return cls()
        return cls(
            cidrs=tuple(str(x).strip() for x in (data.get("cidrs") or []) if str(x).strip()),
            domains=tuple(str(x).strip().lower() for x in (data.get("domains") or []) if str(x).strip()),
            ports=tuple(int(x) for x in (data.get("ports") or []) if str(x).strip().isdigit()),
            ja4s=tuple(str(x).strip() for x in (data.get("ja4s") or []) if str(x).strip()),
            threat_classes=tuple(
                str(x).strip() for x in (data.get("threat_classes") or []) if str(x).strip()
            ),
        )

    @classmethod
    def load(cls, path: str | Path) -> "AllowlistPolicy":
        target = Path(path)
        if not target.is_file():
            return cls()
        try:
            payload = json.loads(target.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls()
        return cls.from_dict(payload)

    def to_dict(self) -> dict[str, Any]:
        return {
            "cidrs": list(self.cidrs),
            "domains": list(self.domains),
            "ports": list(self.ports),
            "ja4s": list(self.ja4s),
            "threat_classes": list(self.threat_classes),
        }

    def match_alert(self, alert: dict[str, Any]) -> tuple[bool, str | None]:
        """Return ``(True, reason)`` if the alert matches a benign allowlist rule."""
        threat_class = str(alert.get("threat_class") or "")
        if self.threat_classes and threat_class not in self.threat_classes:
            return False, None

        for field_name in ("src_ip", "dst_ip"):
            addr = _parse_ip(alert.get(field_name))
            if addr is None:
                continue
            for net in self._networks:
                if addr.version == net.version and addr in net:
                    return True, f"cidr:{field_name}={net}"

        evidence = alert.get("evidence_features") if isinstance(alert.get("evidence_features"), dict) else {}
        if self.domains:
            candidates = [
                alert.get("query_name"),
                evidence.get("query_name"),
                evidence.get("tls_sni"),
            ]
            for raw in candidates:
                if not isinstance(raw, str):
                    continue
                lowered = raw.strip().lower().rstrip(".")
                for suffix in self.domains:
                    clean_suffix = suffix.lstrip(".").rstrip(".")
                    if lowered == clean_suffix or lowered.endswith("." + clean_suffix):
                        return True, f"domain:{clean_suffix}"

        if self.ports:
            for key in ("dst_port", "src_port"):
                val = alert.get(key)
                if val is None:
                    val = evidence.get(key)
                try:
                    if val is not None and int(val) in self.ports:
                        return True, f"port:{key}={int(val)}"
                except (TypeError, ValueError):
                    continue

        if self.ja4s:
            ja4 = evidence.get("tls_ja4") or alert.get("tls_ja4")
            if isinstance(ja4, str) and ja4 in self.ja4s:
                return True, f"ja4:{ja4}"

        return False, None

    def apply_to_alerts(self, alerts: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Tag alerts with ``policy_status`` / ``policy_reason`` without dropping any."""
        output: list[dict[str, Any]] = []
        for alert in alerts:
            copy = dict(alert)
            matched, reason = self.match_alert(copy)
            copy["policy_status"] = "suppressed_by_policy" if matched else "active"
            copy["policy_reason"] = reason
            output.append(copy)
        return output


def alert_feedback_key(alert: dict[str, Any]) -> str:
    dedup = alert.get("deduplication_key")
    if dedup:
        return str(dedup)
    return "|".join((
        str(alert.get("threat_class") or ""),
        str(alert.get("flow_id") or ""),
        str(alert.get("timestamp") or ""),
    ))


def append_feedback(
    path: str | Path,
    *,
    alert: dict[str, Any],
    label: str,
    note: str = "",
) -> dict[str, Any]:
    """Append an analyst triage label to a local JSONL feedback store."""
    normalized = str(label).strip().lower()
    if normalized not in VALID_TRIAGE_LABELS:
        raise ValueError(f"invalid triage label {label!r}; expected one of {VALID_TRIAGE_LABELS}")
    record = {
        "recorded_at": _utc_now(),
        "key": alert_feedback_key(alert),
        "flow_id": alert.get("flow_id"),
        "threat_class": alert.get("threat_class"),
        "severity": alert.get("severity"),
        "src_ip": alert.get("src_ip"),
        "dst_ip": alert.get("dst_ip"),
        "label": normalized,
        "note": str(note or "").strip(),
    }
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    with target.open("a", encoding="utf-8") as handle:
        handle.write(json.dumps(record, sort_keys=True) + "\n")
    return record


def load_feedback(path: str | Path) -> list[dict[str, Any]]:
    target = Path(path)
    if not target.is_file():
        return []
    records: list[dict[str, Any]] = []
    for line in target.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and obj.get("key") and obj.get("label"):
            records.append(obj)
    return records


def latest_feedback_map(path: str | Path) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    for rec in load_feedback(path):
        mapping[str(rec["key"])] = rec
    return mapping
