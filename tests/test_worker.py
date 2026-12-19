from __future__ import annotations

import json
from pathlib import Path

import pytest

from diodeguard.alerts import load_alerts
from diodeguard.checkpoint import load_pipeline_checkpoint
from diodeguard.config import RuntimeConfig
from diodeguard.health import load_health_state
from diodeguard.queue import DurableLocalQueue
from diodeguard.synthetic import generate_traffic_lines, iter_traffic_events, write_traffic_jsonl
from diodeguard.worker import WorkerRuntime


def _spool_config(tmp_path) -> RuntimeConfig:
    return RuntimeConfig(
        source_id="worker-spool",
        spool_dir=str(tmp_path / "spool"),
        checkpoint_path=str(tmp_path / "state" / "pipeline.json"),
        collector_checkpoint_path=str(tmp_path / "state" / "collector.json"),
        alerts_path=str(tmp_path / "alerts.jsonl"),
        health_state_path=str(tmp_path / "health.json"),
        retention_max_alerts=200,
        retention_max_file_bytes=500000,
        poll_seconds=0.0,
    )


def test_worker_spool_cycles_checkpoint_health_retention_and_resume(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    write_traffic_jsonl(spool / "flows.jsonl", 90, seed=5)
    config = _spool_config(tmp_path)
    worker = WorkerRuntime(config)

    first = worker.run_once()
    assert first["pipeline"]["processed"] == 90
    assert first["alerts_written"] > 0
    assert first["health"]["status"] in ("ok", "degraded")
    assert first["retention"] is not None
    assert first["checkpoint"] == config.checkpoint_path
    assert first["collector"]["events_yielded"] == 90
    assert first["collector"]["passive_only"] is True
    assert first["collector"]["read_only_ingest"] is True
    alerts_path = tmp_path / "alerts.jsonl"
    assert alerts_path.exists()
    assert len(load_alerts(alerts_path)) == first["alerts_written"]
    checkpoint = load_pipeline_checkpoint(config.checkpoint_path)
    assert checkpoint.metrics.processed == 90
    assert checkpoint.stream_offset == 90
    assert checkpoint.stream_state["collector"]["events_yielded"] == 90
    health = load_health_state(config.health_state_path)
    assert health["source_id"] == "worker-spool"
    assert health["extra"]["cycle"] == 1

    second = worker.run_once()
    assert second["alerts_written"] == 0
    assert second["pipeline"]["processed"] == 90
    assert second["cycle"] == 2

    # Append the next deterministic slice to the same spool file; byte-offset
    # tailing must ingest only the new lines.
    new_lines = generate_traffic_lines(180, seed=5)[90:]
    with (spool / "flows.jsonl").open("ab") as handle:
        for line in new_lines:
            handle.write(line.encode("utf-8") + b"\n")
    third = worker.run_once()
    assert third["pipeline"]["processed"] == 180
    assert third["collector"]["events_yielded"] == 180
    assert third["collector"]["parse_errors"] == 0

    restored = WorkerRuntime(config)
    assert restored.pipeline.metrics.processed == 180
    fourth = restored.run_once()
    assert fourth["alerts_written"] == 0
    assert fourth["pipeline"]["processed"] == 180
    assert fourth["cycle"] == 1
    assert load_health_state(config.health_state_path)["extra"]["cycle"] == 1


def test_worker_queue_drain_batches_and_resume(tmp_path):
    queue_path = tmp_path / "queue.jsonl"
    queue = DurableLocalQueue(queue_path, max_items=1000, max_bytes=1024 * 1024)
    events = list(iter_traffic_events(25, seed=8))
    for event in events:
        assert queue.publish(event)
    config = RuntimeConfig(
        source_id="worker-queue",
        queue_path=str(queue_path),
        queue_batch_size=10,
        checkpoint_path=str(tmp_path / "state" / "queue-pipeline.json"),
        alerts_path=str(tmp_path / "queue-alerts.jsonl"),
        health_state_path=str(tmp_path / "queue-health.json"),
        poll_seconds=0.0,
    )
    worker = WorkerRuntime(config)
    first = worker.run_once()
    assert first["pipeline"]["processed"] == 10
    assert first["queue"]["consumed"] == 10
    assert first["queue"]["depth"] == 15
    second = worker.run_once()
    assert second["pipeline"]["processed"] == 20
    assert second["queue"]["depth"] == 5
    third = worker.run_once()
    assert third["pipeline"]["processed"] == 25
    assert third["queue"]["depth"] == 0
    fourth = worker.run_once()
    assert fourth["alerts_written"] == 0
    assert fourth["queue"]["depth"] == 0
    assert fourth["pipeline"]["processed"] == 25
    checkpoint = load_pipeline_checkpoint(config.checkpoint_path)
    assert checkpoint.stream_offset == 25
    assert checkpoint.stream_state["queue"]["depth"] == 0

    for event in list(iter_traffic_events(35, seed=8))[25:]:
        assert queue.publish(event)
    fifth = worker.run_once()
    assert fifth["pipeline"]["processed"] == 35
    assert fifth["queue"]["depth"] == 0

    restored = WorkerRuntime(config)
    assert restored.pipeline.metrics.processed == 35
    assert restored.run_once()["alerts_written"] == 0


def test_example_operations_script_end_to_end(tmp_path):
    import importlib.util

    root = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location(
        "example_operations_script", root / "scripts" / "example_operations.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    summary = module.run_example(tmp_path / "ops")
    assert summary["synthetic"] is True
    assert summary["all_verified"] is True
    assert len(summary["verified"]) == 2
    processed = [cycle["processed_events"] for cycle in summary["cycles"]]
    assert processed == [256, 384, 384]
    assert summary["cycles"][0]["alerts_written"] > 0
    assert summary["cycles"][2]["alerts_written"] == 0
    assert Path(summary["config"]).exists()
    assert Path(summary["health_state"]).exists()
    assert all(Path(path).exists() for path in summary["signatures"])


def test_worker_requires_source_and_honors_cycles(tmp_path):
    with pytest.raises(ValueError):
        WorkerRuntime(RuntimeConfig(source_id="no-source"))
    spool = tmp_path / "spool"
    spool.mkdir()
    write_traffic_jsonl(spool / "a.jsonl", 3, seed=1)
    config = RuntimeConfig(
        source_id="cycles",
        spool_dir=str(spool),
        alerts_path=str(tmp_path / "alerts.jsonl"),
        poll_seconds=0.0,
    )
    worker = WorkerRuntime(config)
    results = worker.run_cycles(3, poll_seconds=0.0)
    assert len(results) == 3
    assert [result["cycle"] for result in results] == [1, 2, 3]
    assert results[0]["pipeline"]["processed"] == 3
    assert all(result["pipeline"]["processed"] == 3 for result in results)

    with pytest.raises(ValueError):
        RuntimeConfig(queue_batch_size=0)
    with pytest.raises(ValueError):
        RuntimeConfig(poll_seconds=-1)
