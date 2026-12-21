from __future__ import annotations

from collections import OrderedDict
import hashlib
import json
from pathlib import Path
from typing import Any, Iterable

from .schema import MITRE_ATTACK, alert_to_json, validate_alert

DEDUP_STATE_VERSION = 1


class AlertDeduplicator:
    """Fixed-window suppression per deduplication key with bounded memory."""

    def __init__(self, window_seconds: float = 15.0, max_keys: int = 4096):
        self.window_seconds = max(0.0, float(window_seconds))
        self.max_keys = max(1, int(max_keys))
        self._seen: OrderedDict[str, float] = OrderedDict()
        self.suppressed = 0
        self.evictions = 0

    def should_suppress(self, key: str, epoch: float) -> bool:
        if self.window_seconds <= 0:
            return False
        self._prune(epoch - self.window_seconds)
        last_emitted = self._seen.get(key)
        if last_emitted is not None and epoch - last_emitted < self.window_seconds:
            self.suppressed += 1
            return True
        self._seen[key] = epoch
        self._seen.move_to_end(key)
        while len(self._seen) > self.max_keys:
            self._seen.popitem(last=False)
            self.evictions += 1
        return False

    def _prune(self, cutoff: float) -> None:
        while self._seen:
            first_key = next(iter(self._seen))
            if self._seen[first_key] < cutoff:
                self._seen.popitem(last=False)
            else:
                break

    def stats(self) -> dict[str, Any]:
        return {
            "window_seconds": self.window_seconds,
            "keys": len(self._seen),
            "suppressed": self.suppressed,
            "evictions": self.evictions,
        }

    def to_payload(self) -> dict[str, Any]:
        return {
            "version": DEDUP_STATE_VERSION,
            "window_seconds": self.window_seconds,
            "max_keys": self.max_keys,
            "seen": [[key, epoch] for key, epoch in self._seen.items()],
            "suppressed": self.suppressed,
            "evictions": self.evictions,
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "AlertDeduplicator":
        version = payload.get("version")
        if version != DEDUP_STATE_VERSION:
            raise ValueError(
                f"unsupported deduplication state version: {version!r}"
            )
        dedup = cls(
            window_seconds=float(payload.get("window_seconds", 15.0)),
            max_keys=int(payload.get("max_keys", 4096)),
        )
        for item in payload.get("seen", []):
            if isinstance(item, (list, tuple)) and len(item) == 2:
                dedup._seen[str(item[0])] = float(item[1])
        dedup.suppressed = int(payload.get("suppressed", 0))
        dedup.evictions = int(payload.get("evictions", 0))
        return dedup


class JSONLAlertSink:
    """Append-only hash-chained alert stream; never opens network connections."""

    def __init__(self, path: str | Path, *, append: bool = False, hash_chain: bool = True):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.hash_chain = hash_chain
        self.prev_hash = "GENESIS"
        if append and hash_chain and self.path.exists() and self.path.stat().st_size > 0:
            lines = [ln for ln in self.path.read_text(encoding="utf-8", errors="replace").splitlines() if ln.strip()]
            if lines:
                self.prev_hash = hashlib.sha256((lines[-1] + "\n").encode("utf-8")).hexdigest()
        self._handle = self.path.open("a" if append else "w", encoding="utf-8")

    def write(self, alert: dict[str, Any]) -> None:
        record = dict(alert)
        if not record.get("mitre_attack"):
            record["mitre_attack"] = MITRE_ATTACK.get(str(record.get("threat_class") or ""))
        if self.hash_chain:
            record["prev_hash"] = self.prev_hash
        line = alert_to_json(record) + "\n"
        self._handle.write(line)
        self._handle.flush()
        if self.hash_chain:
            self.prev_hash = hashlib.sha256(line.encode("utf-8")).hexdigest()

    def write_many(self, alerts: Iterable[dict[str, Any]]) -> int:
        count = 0
        for alert in alerts:
            self.write(alert)
            count += 1
        return count

    def close(self) -> None:
        self._handle.close()

    def __enter__(self) -> "JSONLAlertSink":
        return self

    def __exit__(self, *exc_info: Any) -> None:
        self.close()


def verify_alert_chain(path: str | Path) -> dict[str, Any]:
    """Verify SHA-256 ``prev_hash`` chain integrity of an append-only alert JSONL log."""
    file_path = Path(path)
    if not file_path.is_file():
        return {"ok": False, "records": 0, "tampered_at": None, "error": "file not found", "last_hash": None}
    expected = "GENESIS"
    count = 0
    rotated_tail = False
    for raw_line in file_path.read_text(encoding="utf-8", errors="replace").splitlines():
        if not raw_line.strip():
            continue
        try:
            obj = json.loads(raw_line)
        except json.JSONDecodeError:
            return {"ok": False, "records": count, "tampered_at": count, "error": "malformed json", "last_hash": expected}
        prev = obj.get("prev_hash")
        if prev is None:
            return {"ok": False, "records": count, "tampered_at": count, "error": "missing prev_hash", "last_hash": expected}
        if count == 0 and prev != "GENESIS":
            rotated_tail = True
            expected = str(prev)
        if prev != expected:
            return {"ok": False, "records": count, "tampered_at": count, "error": "hash mismatch", "last_hash": expected}
        expected = hashlib.sha256((raw_line + "\n").encode("utf-8")).hexdigest()
        count += 1
    return {
        "ok": True,
        "records": count,
        "tampered_at": None,
        "rotated_tail": rotated_tail,
        "last_hash": expected if count else "GENESIS",
    }


def load_alerts(path: str | Path) -> list[dict[str, Any]]:
    alerts: list[dict[str, Any]] = []
    file_path = Path(path)
    if not file_path.exists():
        return alerts
    for line in file_path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        try:
            alert = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(alert, dict):
            alerts.append(alert)
    return alerts


def validate_alerts(alerts: Iterable[dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for index, alert in enumerate(alerts):
        try:
            validate_alert(alert)
        except ValueError as exc:
            errors.append(f"alert[{index}]: {exc}")
    return errors
