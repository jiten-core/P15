from __future__ import annotations

from collections import OrderedDict
import json
from pathlib import Path
from typing import Any, Iterable

from .schema import alert_to_json, validate_alert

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
    """Append-only structured alert stream; never opens network connections."""

    def __init__(self, path: str | Path, *, append: bool = False):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._handle = self.path.open("a" if append else "w", encoding="utf-8")

    def write(self, alert: dict[str, Any]) -> None:
        self._handle.write(alert_to_json(alert) + "\n")
        self._handle.flush()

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
