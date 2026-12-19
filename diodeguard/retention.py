from __future__ import annotations

from dataclasses import asdict, dataclass
import json
import os
from pathlib import Path
import time
from typing import Any

from .schema import parse_timestamp


@dataclass
class RetentionPolicy:
    """Bounded alert-file retention by age, count and serialized byte size."""

    max_file_bytes: int | None = None
    max_alerts: int | None = None
    max_age_days: float | None = None
    max_backups: int = 3

    def __post_init__(self) -> None:
        if self.max_file_bytes is not None and int(self.max_file_bytes) < 1:
            raise ValueError("max_file_bytes must be >= 1")
        if self.max_alerts is not None and int(self.max_alerts) < 0:
            raise ValueError("max_alerts must be >= 0")
        if self.max_age_days is not None and float(self.max_age_days) < 0:
            raise ValueError("max_age_days must be >= 0")
        if int(self.max_backups) < 0:
            raise ValueError("max_backups must be >= 0")
        if self.max_file_bytes is not None:
            self.max_file_bytes = int(self.max_file_bytes)
        if self.max_alerts is not None:
            self.max_alerts = int(self.max_alerts)
        if self.max_age_days is not None:
            self.max_age_days = float(self.max_age_days)
        self.max_backups = int(self.max_backups)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, payload: dict[str, Any]) -> "RetentionPolicy":
        known = {"max_file_bytes", "max_alerts", "max_age_days", "max_backups"}
        return cls(**{k: v for k, v in (payload or {}).items() if k in known})


def _backup(path: Path, max_backups: int) -> Path | None:
    if max_backups <= 0:
        return None
    oldest = path.with_name(f"{path.name}.{max_backups}")
    if oldest.exists():
        oldest.unlink()
    for index in range(max_backups - 1, 0, -1):
        source = path.with_name(f"{path.name}.{index}")
        target = path.with_name(f"{path.name}.{index + 1}")
        if source.exists():
            os.replace(source, target)
    backup = path.with_name(f"{path.name}.1")
    if path.exists():
        os.replace(path, backup)
        return backup
    return None


def apply_retention(
    path: str | Path,
    policy: RetentionPolicy | None = None,
    *,
    now: float | None = None,
) -> dict[str, Any]:
    """Apply retention to a JSONL alert stream with optional rotated backups.

    Retained alerts keep their original line text. Malformed JSON lines are
    counted and removed. The rewrite is atomic (temp file + replace) after
    optional numbered backups are rotated.
    """
    target = Path(path)
    active = policy or RetentionPolicy()
    summary: dict[str, Any] = {
        "path": str(target),
        "exists": target.exists(),
        "input_lines": 0,
        "kept": 0,
        "removed_age": 0,
        "removed_count": 0,
        "removed_size": 0,
        "malformed_dropped": 0,
        "blank_dropped": 0,
        "rotated": False,
        "backup": None,
        "bytes_before": 0,
        "bytes_after": 0,
        "policy": active.to_dict(),
    }
    if not target.exists():
        return summary

    raw = target.read_bytes()
    summary["bytes_before"] = len(raw)
    now_epoch = (
        time.time() if now is None
        else (now.timestamp() if hasattr(now, "timestamp") else float(now))
    )
    records: list[tuple[str, dict[str, Any], float | None]] = []
    for raw_line in raw.split(b"\n"):
        if not raw_line.strip():
            if raw_line:
                summary["blank_dropped"] += 1
            continue
        summary["input_lines"] += 1
        try:
            text = raw_line.decode("utf-8")
            alert = json.loads(text)
        except (UnicodeDecodeError, json.JSONDecodeError):
            summary["malformed_dropped"] += 1
            continue
        if not isinstance(alert, dict):
            summary["malformed_dropped"] += 1
            continue
        timestamp = alert.get("timestamp")
        epoch: float | None = None
        if isinstance(timestamp, str) and timestamp:
            try:
                epoch = parse_timestamp(timestamp)
            except ValueError:
                epoch = None
        records.append((text.rstrip("\r"), alert, epoch))

    if active.max_age_days is not None:
        cutoff = now_epoch - active.max_age_days * 86400.0
        kept_records = []
        for record in records:
            epoch = record[2]
            if epoch is not None and epoch < cutoff:
                summary["removed_age"] += 1
            else:
                kept_records.append(record)
        records = kept_records

    if active.max_alerts is not None and len(records) > active.max_alerts:
        drop_count = len(records) - active.max_alerts
        summary["removed_count"] += drop_count
        records = records[drop_count:] if active.max_alerts > 0 else []

    if active.max_file_bytes is not None:
        sizes = [len(record[0].encode("utf-8")) + 1 for record in records]
        total = sum(sizes)
        drop_count = 0
        while records and total > active.max_file_bytes:
            total -= sizes[drop_count]
            drop_count += 1
        if drop_count:
            summary["removed_size"] += drop_count
            records = records[drop_count:]

    retained_lines = [record[0] for record in records]
    output_bytes = (
        ("\n".join(retained_lines) + "\n").encode("utf-8")
        if retained_lines else b""
    )
    summary["kept"] = len(records)
    summary["bytes_after"] = len(output_bytes)
    removed_any = (
        summary["removed_age"] > 0
        or summary["removed_count"] > 0
        or summary["removed_size"] > 0
        or summary["malformed_dropped"] > 0
        or summary["blank_dropped"] > 0
        or output_bytes != raw
    )
    if removed_any:
        if active.max_backups > 0:
            backup = _backup(target, active.max_backups)
            summary["backup"] = str(backup) if backup is not None else None
        temp = target.with_name(target.name + ".tmp")
        temp.write_bytes(output_bytes)
        os.replace(temp, target)
        summary["rotated"] = active.max_backups > 0
    return summary
