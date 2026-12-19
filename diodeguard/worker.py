from __future__ import annotations

from pathlib import Path
import time
from typing import Any

from .alerts import JSONLAlertSink
from .checkpoint import load_pipeline_checkpoint, save_pipeline_checkpoint
from .collector import SpoolCollector, run_collector
from .config import RuntimeConfig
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
            self.collector = SpoolCollector(
                config.spool_dir,
                checkpoint_path=config.collector_checkpoint_path,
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

    def _collector_state(self) -> dict[str, Any] | None:
        if self.collector is None:
            return None
        state = self.collector.summary()
        state["errors"] = int(self.collector.parse_errors)
        return state

    def _health(self, *, alerts_written: int) -> dict[str, Any]:
        return build_health_snapshot(
            self.pipeline,
            source_id=self.pipeline.config.source_id,
            collector_state=self._collector_state(),
            queue=self.queue,
            started_monotonic=self.started_monotonic,
            extra={"cycle": self.cycle, "alerts_written": alerts_written},
        )

    def run_once(self) -> dict[str, Any]:
        self.cycle += 1
        alerts: list[dict[str, Any]] = []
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
        with JSONLAlertSink(self.config.alerts_path, append=True) as sink:
            alerts_written = sink.write_many(alerts)

        retention_summary = None
        if any(
            limit is not None
            for limit in (
                self.config.retention_max_file_bytes,
                self.config.retention_max_alerts,
                self.config.retention_max_age_days,
            )
        ):
            retention_summary = apply_retention(
                self.config.alerts_path, self.config.retention_policy()
            )

        checkpoint_path = None
        stream_state = {
            "collector": self._collector_state(),
            "queue": self.queue.stats() if self.queue is not None else None,
        }
        if self.config.checkpoint_path:
            checkpoint_path = save_pipeline_checkpoint(
                self.pipeline,
                self.config.checkpoint_path,
                stream_offset=self.pipeline.metrics.processed,
                stream_state=stream_state,
            )

        health = self._health(alerts_written=alerts_written)
        if self.config.health_state_path:
            write_health_state(self.config.health_state_path, health)

        return {
            "cycle": self.cycle,
            "alerts_written": alerts_written,
            "pipeline": self.pipeline.metrics_snapshot(),
            "collector": self._collector_state(),
            "queue": self.queue.stats() if self.queue is not None else None,
            "retention": retention_summary,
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
