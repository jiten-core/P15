from __future__ import annotations

from pathlib import Path
import shutil
import time
from typing import Any

from .alerts import JSONLAlertSink
from .checkpoint import load_pipeline_checkpoint, save_pipeline_checkpoint
from .collector import SpoolCollector, run_collector
from .config import RuntimeConfig
from .exporters import export_alerts
from .health import build_health_snapshot, write_health_state
from .pipeline import StreamPipeline
from .queue import DurableLocalQueue, drain_broker_into_pipeline
from .retention import apply_retention


class WorkerRuntime:
    """Config-driven local worker for spool collection or durable queue drain.

    All input paths are read-only; alerts, checkpoints, queue state and health
    snapshots are local files. No sockets or enforcement actions are used.
    """

    def __init__(
        self,
        config: RuntimeConfig,
        *,
        pipeline: StreamPipeline | None = None,
        collector: SpoolCollector | None = None,
        queue: DurableLocalQueue | None = None,
    ):
        self.config = config
        self.started_monotonic = time.monotonic()
        self.cycle = 0
        if pipeline is not None:
            self.pipeline = pipeline
        elif config.checkpoint_path and Path(config.checkpoint_path).exists():
            self.pipeline = load_pipeline_checkpoint(config.checkpoint_path)
        else:
            self.pipeline = config.build_pipeline()
        self.collector = collector
        if self.collector is None and config.spool_dir:
            default_cc = config.collector_checkpoint_path
            if default_cc is None:
                # Never default the checkpoint inside spool_dir (may be mounted :ro on a data diode).
                state_base = (
                    Path(config.checkpoint_path).parent
                    if config.checkpoint_path
                    else Path(config.alerts_path).parent
                )
                default_cc = str(state_base / ".diodeguard-collector-checkpoint.json")
            self.collector = SpoolCollector(
                config.spool_dir,
                checkpoint_path=default_cc,
                source_prefix=config.source_id,
            )
        self.queue = queue
        if self.queue is None and config.queue_path:
            self.queue = DurableLocalQueue(
                config.queue_path,
                max_items=config.queue_max_items,
                max_bytes=config.queue_max_bytes,
            )
        if self.collector is None and self.queue is None:
            raise ValueError(
                "worker requires spool_dir or queue_path in runtime configuration"
            )
        self.last_error: str | None = None
        self.errors: list[str] = []
        self.consecutive_errors = 0

    def _collector_state(self) -> dict[str, Any] | None:
        if self.collector is None:
            return None
        state = self.collector.summary()
        state["errors"] = int(self.collector.parse_errors)
        return state

    def disk_status(self) -> dict[str, Any]:
        minimum = int(self.config.min_free_bytes)
        target = Path(self.config.alerts_path).parent
        usage_path = target
        while not usage_path.exists() and usage_path != usage_path.parent:
            usage_path = usage_path.parent
        if minimum <= 0:
            return {
                "ok": True,
                "path": str(usage_path),
                "free_bytes": None,
                "min_free_bytes": 0,
            }
        try:
            usage = shutil.disk_usage(usage_path)
        except OSError as exc:
            return {
                "ok": False,
                "path": str(usage_path),
                "free_bytes": None,
                "min_free_bytes": minimum,
                "error": str(exc),
            }
        return {
            "ok": usage.free >= minimum,
            "path": str(usage_path),
            "free_bytes": int(usage.free),
            "min_free_bytes": minimum,
        }

    def _health(self, *, alerts_written: int, extra: dict[str, Any] | None = None) -> dict[str, Any]:
        details = {
            "cycle": self.cycle,
            "alerts_written": alerts_written,
            "last_error": self.last_error,
            "errors": list(self.errors),
        }
        if extra:
            details.update(extra)
        health = build_health_snapshot(
            self.pipeline,
            source_id=self.pipeline.config.source_id,
            collector_state=self._collector_state(),
            queue=self.queue,
            started_monotonic=self.started_monotonic,
            extra=details,
        )
        reasons = list(health.get("degraded_reasons") or [])
        error_messages = [str(item) for item in self.errors if item]
        if self.last_error and str(self.last_error) not in error_messages:
            error_messages.append(str(self.last_error))
        if error_messages:
            health["degraded"] = True
            health["status"] = "degraded"
            for message in error_messages:
                if message not in reasons:
                    reasons.append(message)
        health["degraded_reasons"] = reasons
        return health

    def _record_failure(self, message: str) -> None:
        self.last_error = message
        self.errors.append(message)

    def run_once(self) -> dict[str, Any]:
        self.cycle += 1
        self.errors = []
        self.last_error = None
        disk = self.disk_status()
        if not disk["ok"]:
            self._record_failure(
                f"low disk space: {disk.get('free_bytes')} bytes free; "
                f"minimum {disk.get('min_free_bytes')}"
            )
            self.consecutive_errors += 1
            health = self._health(
                alerts_written=0,
                extra={"disk": disk, "skipped": "low_disk"},
            )
            if self.config.health_state_path:
                try:
                    write_health_state(self.config.health_state_path, health)
                except Exception as exc:  # noqa: BLE001 - report health write failure
                    message = f"health state write failed: {exc}"
                    self._record_failure(message)
                    health["status"] = "degraded"
                    health["degraded"] = True
                    reasons = list(health.get("degraded_reasons") or [])
                    if message not in reasons:
                        reasons.append(message)
                    health["degraded_reasons"] = reasons
                    health["extra"]["errors"] = list(self.errors)
                    health["extra"]["last_error"] = self.last_error
            return {
                "cycle": self.cycle,
                "alerts_written": 0,
                "processed_events": 0,
                "skipped": "low_disk",
                "disk": disk,
                "errors": list(self.errors),
                "pipeline": self.pipeline.metrics_snapshot(),
                "collector": self._collector_state(),
                "queue": self.queue.stats() if self.queue is not None else None,
                "retention": None,
                "export": None,
                "checkpoint": None,
                "health": health,
            }

        alerts: list[dict[str, Any]] = []
        try:
            if self.collector is not None:
                alerts.extend(run_collector(self.collector, self.pipeline))
            if self.queue is not None:
                alerts.extend(
                    drain_broker_into_pipeline(
                        self.queue,
                        self.pipeline,
                        limit=self.config.queue_batch_size,
                    )
                )
        except Exception as exc:  # noqa: BLE001 - keep the worker cycle alive
            self._record_failure(f"input processing failed: {exc}")

        alerts_written = 0
        try:
            with JSONLAlertSink(self.config.alerts_path, append=True) as sink:
                alerts_written = sink.write_many(alerts)
        except Exception as exc:  # noqa: BLE001 - keep the worker cycle alive
            self._record_failure(f"alert write failed: {exc}")

        export_summary = None
        if self.config.siem_export_path and alerts:
            try:
                exported = export_alerts(
                    alerts,
                    self.config.siem_export_path,
                    format=self.config.siem_export_format,
                    append=self.config.siem_export_append,
                )
                export_summary = {
                    "path": self.config.siem_export_path,
                    "format": self.config.siem_export_format,
                    "alerts_written": exported,
                }
            except Exception as exc:  # noqa: BLE001 - keep the worker cycle alive
                self._record_failure(f"SIEM export failed: {exc}")

        retention_summary = None
        if any(
            limit is not None
            for limit in (
                self.config.retention_max_file_bytes,
                self.config.retention_max_alerts,
                self.config.retention_max_age_days,
            )
        ):
            try:
                retention_summary = apply_retention(
                    self.config.alerts_path, self.config.retention_policy()
                )
            except Exception as exc:  # noqa: BLE001 - keep the worker cycle alive
                self._record_failure(f"retention failed: {exc}")

        checkpoint_path = None
        stream_state = {
            "collector": self._collector_state(),
            "queue": self.queue.stats() if self.queue is not None else None,
        }
        if self.config.checkpoint_path:
            try:
                checkpoint_path = save_pipeline_checkpoint(
                    self.pipeline,
                    self.config.checkpoint_path,
                    stream_offset=self.pipeline.metrics.processed,
                    stream_state=stream_state,
                )
            except Exception as exc:  # noqa: BLE001 - keep the worker cycle alive
                self._record_failure(f"checkpoint write failed: {exc}")

        health = self._health(
            alerts_written=alerts_written,
            extra={"disk": disk, "skipped": None},
        )
        if self.config.health_state_path:
            try:
                write_health_state(self.config.health_state_path, health)
            except Exception as exc:  # noqa: BLE001 - report health write failure
                message = f"health state write failed: {exc}"
                self._record_failure(message)
                health["status"] = "degraded"
                health["degraded"] = True
                reasons = list(health.get("degraded_reasons") or [])
                if message not in reasons:
                    reasons.append(message)
                health["degraded_reasons"] = reasons
                health["extra"]["errors"] = list(self.errors)
                health["extra"]["last_error"] = self.last_error

        if self.errors:
            self.consecutive_errors += 1
        else:
            self.consecutive_errors = 0
        return {
            "cycle": self.cycle,
            "alerts_written": alerts_written,
            "processed_events": self.pipeline.metrics.processed,
            "skipped": None,
            "errors": list(self.errors),
            "disk": disk,
            "pipeline": self.pipeline.metrics_snapshot(),
            "collector": self._collector_state(),
            "queue": self.queue.stats() if self.queue is not None else None,
            "retention": retention_summary,
            "export": export_summary,
            "checkpoint": str(checkpoint_path) if checkpoint_path else None,
            "health": health,
        }

    def run_cycles(
        self,
        cycles: int = 1,
        *,
        poll_seconds: float | None = None,
    ) -> list[dict[str, Any]]:
        count = max(0, int(cycles))
        pause = self.config.poll_seconds if poll_seconds is None else max(0.0, float(poll_seconds))
        results: list[dict[str, Any]] = []
        for index in range(count):
            results.append(self.run_once())
            if index < count - 1 and pause > 0:
                time.sleep(pause)
        return results
