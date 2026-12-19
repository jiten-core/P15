from __future__ import annotations

from collections import OrderedDict
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
import json
from math import sqrt
import os
from pathlib import Path
from typing import Any

BASELINE_VERSION = 1
METRICS = ("bytes_out", "bytes_in", "packets", "duration_ms")


@dataclass
class BaselineConfig:
    max_keys: int = 4096
    ttl_seconds: float = 1800.0
    min_samples: int = 5


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _event_epoch(event: Any) -> float:
    epoch = event.get("epoch") if hasattr(event, "get") else None
    if epoch is not None:
        try:
            return float(epoch)
        except (TypeError, ValueError):
            pass
    return 0.0


def _new_entry(epoch: float) -> dict[str, Any]:
    return {"metrics": {}, "last_seen": epoch}


def _update_and_zscore(
    entry: dict[str, Any],
    metric: str,
    value: float | None,
    min_samples: int,
) -> float | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        number = float(value)
    except (TypeError, ValueError):
        return None
    if number != number or number in (float("inf"), float("-inf")):
        return None
    stats = entry["metrics"].get(metric)
    zscore = None
    if stats is not None and int(stats["count"]) >= min_samples:
        count = int(stats["count"])
        variance = float(stats["m2"]) / max(1, count - 1)
        std = sqrt(variance) if variance > 0 else 0.0
        mean = float(stats["mean"])
        if std > 0:
            zscore = round((number - mean) / std, 4)
        elif number != mean:
            # A constant history still has a meaningful scale; avoid dividing
            # by zero and treat a departure from an identical baseline as a
            # large deviation relative to 5% of the observed mean.
            scale = max(abs(mean) * 0.05, 1e-6)
            zscore = round((number - mean) / scale, 4)
    if stats is None:
        stats = {"count": 0, "mean": 0.0, "m2": 0.0}
        entry["metrics"][metric] = stats
    count = int(stats["count"]) + 1
    delta = number - float(stats["mean"])
    mean = float(stats["mean"]) + delta / count
    delta2 = number - mean
    stats["count"] = count
    stats["mean"] = mean
    stats["m2"] = float(stats["m2"]) + delta * delta2
    return zscore


class LinkServiceBaseline:
    """Bounded online baselines per observed link and per service.

    Tracks Welford mean/variance for byte/packet/duration metrics keyed by
    observed link ``(src_ip, dst_ip)`` and service
    ``(dst_ip, dst_port, protocol)``. Missing fields are skipped rather than
    treated as zero. State is bounded by ``max_keys`` and TTL and can be
    persisted as JSON.
    """

    def __init__(self, config: BaselineConfig | None = None):
        self.config = config or BaselineConfig()
        self.links: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()
        self.services: OrderedDict[tuple[Any, ...], dict[str, Any]] = OrderedDict()
        self.observations = 0
        self.evictions = 0
        self.expired_keys = 0

    def _evict_ttl(self, store: OrderedDict, epoch: float) -> None:
        cutoff = epoch - self.config.ttl_seconds
        while store:
            first_key = next(iter(store))
            if float(store[first_key].get("last_seen", 0.0)) < cutoff:
                store.popitem(last=False)
                self.expired_keys += 1
            else:
                break

    def _bounded_entry(self, store: OrderedDict, key: tuple, epoch: float) -> dict[str, Any]:
        self._evict_ttl(store, epoch)
        entry = store.get(key)
        if entry is None:
            entry = _new_entry(epoch)
            store[key] = entry
            while len(store) > self.config.max_keys:
                store.popitem(last=False)
                self.evictions += 1
        else:
            entry["last_seen"] = max(float(entry.get("last_seen", epoch)), epoch)
            store.move_to_end(key)
        return entry

    def _observe_key(
        self,
        store: OrderedDict,
        key: tuple | None,
        *,
        prefix: str,
        values: dict[str, float | None],
        epoch: float,
    ) -> dict[str, Any]:
        result: dict[str, Any] = {
            f"{prefix}_bytes_out_zscore": None,
            f"{prefix}_bytes_in_zscore": None,
            f"{prefix}_packets_zscore": None,
            f"{prefix}_duration_ms_zscore": None,
            f"{prefix}_baseline_samples": 0,
        }
        if key is None:
            return result
        entry = self._bounded_entry(store, key, epoch)
        for metric in METRICS:
            zscore = _update_and_zscore(
                entry, metric, values.get(metric), self.config.min_samples
            )
            result[f"{prefix}_{metric}_zscore"] = zscore
        entry["last_seen"] = max(float(entry.get("last_seen", epoch)), epoch)
        byte_stats = entry["metrics"].get("bytes_out")
        result[f"{prefix}_baseline_samples"] = (
            int(byte_stats["count"]) if byte_stats else 0
        )
        return result

    def observe(self, event: Any) -> dict[str, Any]:
        epoch = _event_epoch(event)
        src = event.get("src_ip")
        dst = event.get("dst_ip")
        dst_port = event.get("dst_port")
        protocol = event.get("protocol")
        values = {
            "bytes_out": event.get("bytes_out"),
            "bytes_in": event.get("bytes_in"),
            "packets": event.get("packets"),
            "duration_ms": event.get("duration_ms"),
        }
        link_key = (src, dst) if src is not None and dst is not None else None
        service_key = (
            (dst, dst_port, protocol)
            if dst is not None and dst_port is not None
            else None
        )
        link_values = self._observe_key(
            self.links, link_key, prefix="link", values=values, epoch=epoch
        )
        service_values = self._observe_key(
            self.services, service_key, prefix="service", values=values, epoch=epoch
        )
        self.observations += 1
        merged = dict(link_values)
        merged.update(service_values)
        return merged

    def stats(self) -> dict[str, Any]:
        return {
            "observations": self.observations,
            "links": len(self.links),
            "services": len(self.services),
            "evictions": self.evictions,
            "expired_keys": self.expired_keys,
            "max_keys": self.config.max_keys,
            "ttl_seconds": self.config.ttl_seconds,
            "min_samples": self.config.min_samples,
        }

    def to_payload(self) -> dict[str, Any]:
        return {
            "version": BASELINE_VERSION,
            "config": asdict(self.config),
            "observations": self.observations,
            "evictions": self.evictions,
            "expired_keys": self.expired_keys,
            "links": [
                {"key": list(key), "entry": entry}
                for key, entry in self.links.items()
            ],
            "services": [
                {"key": list(key), "entry": entry}
                for key, entry in self.services.items()
            ],
        }

    @classmethod
    def from_payload(cls, payload: dict[str, Any]) -> "LinkServiceBaseline":
        if payload.get("version") != BASELINE_VERSION:
            raise ValueError(
                f"unsupported baseline state version: {payload.get('version')!r}"
            )
        config_payload = payload.get("config") or {}
        baseline = cls(BaselineConfig(
            max_keys=int(config_payload.get("max_keys", 4096)),
            ttl_seconds=float(config_payload.get("ttl_seconds", 1800.0)),
            min_samples=int(config_payload.get("min_samples", 5)),
        ))
        for attr in ("links", "services"):
            store = getattr(baseline, attr)
            for item in payload.get(attr, []):
                key = tuple(item.get("key") or [])
                entry = item.get("entry") or {}
                store[key] = {
                    "metrics": dict(entry.get("metrics") or {}),
                    "last_seen": float(entry.get("last_seen", 0.0)),
                }
        baseline.observations = int(payload.get("observations", 0))
        baseline.evictions = int(payload.get("evictions", 0))
        baseline.expired_keys = int(payload.get("expired_keys", 0))
        return baseline

    def save(self, path: str | Path) -> Path:
        output = Path(path)
        output.parent.mkdir(parents=True, exist_ok=True)
        temp = output.with_name(output.name + ".tmp")
        payload = self.to_payload()
        payload["saved_at"] = _now_iso()
        temp.write_text(
            json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        os.replace(temp, output)
        return output

    @classmethod
    def load(cls, path: str | Path) -> "LinkServiceBaseline":
        payload = json.loads(Path(path).read_text(encoding="utf-8"))
        return cls.from_payload(payload)
