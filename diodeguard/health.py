from __future__ import annotations

from datetime import datetime, timezone
import json
import os
from pathlib import Path
import time
from typing import Any

from .checkpoint import load_pipeline_checkpoint
from .schema import SCHEMA_VERSION

HEALTH_VERSION = 1


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_health_snapshot(
    pipeline: Any | None = None,
    *,
    source_id: str | None = None,
    collector_state: dict[str, Any] | None = None,
    queue: Any | None = None,
    started_monotonic: float | None = None,
    extra: dict[str, Any] | None = None,
    persisted: bool = False,
) -> dict[str, Any]:
    """Build a read-only health/metrics snapshot without any network activity."""
    degraded = False
    reasons: list[str] = []
    pipeline_metrics: dict[str, Any] | None = None
    if pipeline is not None:
        pipeline_metrics = pipeline.metrics_snapshot()
        if pipeline_metrics.get("degraded"):
            degraded = True
            reasons.append(pipeline_metrics.get("last_error") or "pipeline degraded")
    queue_stats: dict[str, Any] | None = None
    if queue is not None:
        queue_stats = queue.stats() if hasattr(queue, "stats") else dict(queue)
        if queue_stats.get("degraded"):
            degraded = True
            reasons.append("queue capacity drops recorded")
    if isinstance(collector_state, dict):
        if collector_state.get("degraded") or collector_state.get("errors"):
            degraded = True
            reasons.append("collector reported errors")
    uptime = None
    if started_monotonic is not None:
        uptime = round(max(0.0, time.monotonic() - float(started_monotonic)), 3)
    snapshot: dict[str, Any] = {
        "health_version": HEALTH_VERSION,
        "service": "diodeguard",
        "schema_version": SCHEMA_VERSION,
        "status": "degraded" if degraded else "ok",
        "degraded": degraded,
        "degraded_reasons": reasons,
        "timestamp": _utc_now(),
        "uptime_seconds": uptime,
        "source_id": source_id,
        "persisted": persisted,
        "pipeline": pipeline_metrics,
        "queue": queue_stats,
        "collector": collector_state,
        "extra": extra or {},
    }
    return snapshot


def health_from_checkpoint(path: str | Path) -> dict[str, Any]:
    pipeline = load_pipeline_checkpoint(path)
    return build_health_snapshot(
        pipeline,
        source_id=pipeline.config.source_id,
        persisted=True,
    )


def write_health_state(path: str | Path, snapshot: dict[str, Any]) -> Path:
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    temp = output.with_name(output.name + ".tmp")
    temp.write_text(
        json.dumps(snapshot, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    os.replace(temp, output)
    return output


def load_health_state(path: str | Path) -> dict[str, Any]:
    payload = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("health state must be a JSON object")
    return payload


def is_healthy(snapshot: dict[str, Any]) -> bool:
    return snapshot.get("status") == "ok" and not snapshot.get("degraded", False)
