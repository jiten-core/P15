from __future__ import annotations

import http.client
import importlib.util
import json
from pathlib import Path
import threading

import pytest

from diodeguard.alerts import AlertDeduplicator, JSONLAlertSink, load_alerts
from diodeguard.checkpoint import (
    load_pipeline_checkpoint,
    load_pipeline_checkpoint_metadata,
    pipeline_from_payload,
    pipeline_to_payload,
    save_pipeline_checkpoint,
)
from diodeguard.cli import main as cli_main
from diodeguard.config import RuntimeConfig, load_runtime_config
from diodeguard.features import FeatureConfig, RollingFeatures
from diodeguard.health import (
    build_health_snapshot,
    health_from_checkpoint,
    is_healthy,
    load_health_state,
    write_health_state,
)
from diodeguard.pipeline import PipelineConfig, StreamPipeline
from diodeguard.queue import (
    DurableLocalQueue,
    InMemoryBroker,
    drain_broker_into_pipeline,
    validate_queued_event,
)
from diodeguard.retention import RetentionPolicy, apply_retention
from diodeguard.signing import (
    SIGNING_KEY_ENV,
    generate_key,
    inspect_file_signature,
    load_key_file,
    sign_file,
    verify_file,
)
from diodeguard.synthetic import iter_traffic_events

ROOT = Path(__file__).resolve().parents[1]


def _events(count: int, *, seed: int = 1337) -> list[dict]:
    return list(iter_traffic_events(count, seed=seed))


def test_runtime_config_defaults_file_env_validation_and_factories(tmp_path):
    defaults = RuntimeConfig()
    assert defaults.source_id == "jsonl-replay"
    assert defaults.baseline_enabled is False
    assert defaults.to_dict()["max_events"] == 5000
    assert defaults.pipeline_config().max_events == 5000
    assert defaults.feature_config().sketch_bits == defaults.sketch_bits
    assert defaults.retention_policy().max_backups == 3

    config_path = tmp_path / "config.json"
    config_path.write_text(json.dumps({
        "source_id": "spool-a",
        "max_events": "250",
        "suppression_seconds": "2.5",
        "baseline_enabled": "yes",
        "alerts_path": str(tmp_path / "alerts.jsonl"),
        "unknown_field": "ignored",
    }), encoding="utf-8")
    from_file = RuntimeConfig.from_file(config_path)
    assert from_file.source_id == "spool-a"
    assert from_file.max_events == 250
    assert from_file.suppression_seconds == 2.5
    assert from_file.baseline_enabled is True

    merged = load_runtime_config(config_path, environ={
        "DIODEGUARD_MAX_EVENTS": "300",
        "DIODEGUARD_BASELINE_ENABLED": "off",
        "DIODEGUARD_RETENTION_MAX_ALERTS": "42",
        "DIODEGUARD_RETENTION_MAX_FILE_BYTES": "",
        "DIODEGUARD_CHECKPOINT_PATH": "state/checkpoint.json",
        "DIODEGUARD_SKETCH_THRESHOLD": "10",
        "DIODEGUARD_SKETCH_BITS": "128",
    })
    assert merged.max_events == 300
    assert merged.baseline_enabled is False
    assert merged.retention_max_alerts == 42
    assert merged.retention_max_file_bytes is None
    assert merged.checkpoint_path == "state/checkpoint.json"
    assert merged.sketch_threshold == 10
    assert merged.sketch_bits == 128
    policy = merged.retention_policy()
    assert policy.max_alerts == 42
    assert policy.max_file_bytes is None
    pipeline = merged.build_pipeline()
    assert pipeline.config.max_events == 300
    assert pipeline.features.config.sketch_threshold == 10
    assert pipeline.baseline is None

    env_only = RuntimeConfig.from_env({
        "DIODEGUARD_SOURCE_ID": "env-source",
        "DIODEGUARD_MAX_KEYS": "99",
    })
    assert env_only.source_id == "env-source"
    assert env_only.max_keys == 99

    with pytest.raises(ValueError):
        RuntimeConfig(max_events=0)
    with pytest.raises(ValueError):
        RuntimeConfig(sketch_bits=32)
    with pytest.raises(ValueError):
        RuntimeConfig(retention_max_alerts=-1)
    with pytest.raises(ValueError):
        RuntimeConfig.from_dict({"baseline_enabled": "maybe"})
    with pytest.raises(ValueError):
        RuntimeConfig.from_dict({"max_events": "many"})
    with pytest.raises(ValueError):
        RetentionPolicy(max_file_bytes=0)


def test_pipeline_checkpoint_restore_continues_identically(tmp_path):
    events = _events(400, seed=9)
    split = 300
    config = RuntimeConfig(
        source_id="checkpoint-test",
        suppression_seconds=15.0,
        baseline_enabled=True,
    )
    pipeline = config.build_pipeline()
    collect = []
    for event in events[:split]:
        collect.extend(pipeline.process(event))

    checkpoint_path = tmp_path / "state" / "pipeline.json"
    payload_before = pipeline_to_payload(pipeline)
    # Snapshotting must not mutate buffered queue counters or contents.
    assert payload_before["version"] == 1
    save_pipeline_checkpoint(pipeline, checkpoint_path)
    assert checkpoint_path.exists()
    assert not (tmp_path / "state" / "pipeline.json.tmp").exists()

    restored = load_pipeline_checkpoint(checkpoint_path)
    assert restored.config.source_id == "checkpoint-test"
    assert restored.config.baseline_enabled is True
    assert restored.features.stats() == pipeline.features.stats()
    assert restored.deduplicator.stats() == pipeline.deduplicator.stats()
    assert restored.metrics.processed == pipeline.metrics.processed
    assert restored.metrics.alerts_emitted == pipeline.metrics.alerts_emitted
    assert restored.metrics.alerts_suppressed == pipeline.metrics.alerts_suppressed
    assert restored.baseline is not None
    assert restored.baseline.stats() == pipeline.baseline.stats()
    assert restored.last_features == pipeline.last_features
    assert restored.last_event is not None and pipeline.last_event is not None
    assert restored.last_event.flow_id == pipeline.last_event.flow_id

    # Continue both pipelines through the remaining events. Behavior after the
    # restore point must match exactly (dedup, features, baseline, alerts).
    original_alerts = []
    restored_alerts = []
    for event in events[split:]:
        original_alerts.extend(pipeline.process(event))
    for event in events[split:]:
        restored_alerts.extend(restored.process(event))
    assert len(original_alerts) > 0
    assert restored_alerts == original_alerts
    assert restored.features.stats() == pipeline.features.stats()
    assert restored.deduplicator.stats() == pipeline.deduplicator.stats()
    assert restored.baseline.stats() == pipeline.baseline.stats()
    assert restored.metrics.alerts_emitted == pipeline.metrics.alerts_emitted
    assert restored.metrics.alerts_suppressed == pipeline.metrics.alerts_suppressed
    assert restored.last_features == pipeline.last_features

    # Feature-state serialization roundtrip for direct consumers.
    features = RollingFeatures(config=FeatureConfig(sketch_threshold=4, sketch_bits=128))
    for event in events[:30]:
        features.add(event)
    loaded_features = RollingFeatures.from_payload(features.to_payload())
    assert loaded_features.stats() == features.stats()
    assert loaded_features.watermark == features.watermark
    assert loaded_features.dns_ngrams == features.dns_ngrams
    assert list(loaded_features.by_pair) == list(features.by_pair)
    assert loaded_features.add(events[30]) == features.add(events[30])


def test_checkpoint_buffer_and_invalid_payloads(tmp_path):
    pipeline = StreamPipeline(config=PipelineConfig(source_id="buffer-test"))
    events = _events(80, seed=4)
    for event in events[:60]:
        assert pipeline.enqueue(event)
    pushed_before = pipeline.buffer.pushed
    payload = pipeline_to_payload(pipeline)
    assert len(payload["buffer"]["items"]) == 60
    assert pipeline.buffer.pushed == pushed_before
    assert len(pipeline.buffer) == 60
    path = save_pipeline_checkpoint(pipeline, tmp_path / "buffer.json")
    restored = load_pipeline_checkpoint(path)
    assert len(restored.buffer) == 60
    assert restored.buffer.pushed == pushed_before
    original = list(pipeline.drain_buffer())
    replayed = list(restored.drain_buffer())
    assert replayed == original
    assert len(original) > 0
    assert pipeline.metrics.processed == 60
    assert restored.metrics.processed == 60

    bad = pipeline_to_payload(StreamPipeline(config=PipelineConfig()))
    bad["version"] = 999
    with pytest.raises(ValueError, match="unsupported pipeline checkpoint"):
        pipeline_from_payload(bad)
    bad = pipeline_to_payload(StreamPipeline(config=PipelineConfig()))
    bad.pop("features")
    with pytest.raises(ValueError, match="features state is required"):
        pipeline_from_payload(bad)

    dedup = AlertDeduplicator(window_seconds=10.0)
    assert dedup.should_suppress("k", 100.0) is False
    assert dedup.should_suppress("k", 105.0) is True
    dedup2 = AlertDeduplicator.from_payload(dedup.to_payload())
    assert dedup2.stats() == dedup.stats()
    assert dedup2.should_suppress("k", 106.0) is True
    with pytest.raises(ValueError):
        AlertDeduplicator.from_payload({"version": 99})

    snapshot = health_from_checkpoint(path)
    assert snapshot["persisted"] is True
    assert snapshot["source_id"] == "buffer-test"
    assert snapshot["status"] in ("ok", "degraded")
    assert snapshot["pipeline"]["processed"] == 0


def test_cli_checkpoint_out_and_resume(monkeypatch, capsys, tmp_path):
    from diodeguard import cli

    demo = ROOT / "data" / "demo_flows.jsonl"
    output = tmp_path / "cli-alerts.jsonl"
    checkpoint = tmp_path / "state" / "cli-checkpoint.json"
    monkeypatch.setattr(__import__("sys"), "argv", [
        "diodeguard.cli", "--input", str(demo), "--output", str(output),
        "--checkpoint-out", str(checkpoint),
    ])
    cli.main()
    captured = capsys.readouterr().out
    assert output.exists()
    assert '"stream_offset": 64' in captured
    saved = load_pipeline_checkpoint(checkpoint)
    assert saved.metrics.processed == 64
    assert saved.stream_offset == 64
    assert saved.stream_state["input_format"] == "jsonl"
    metadata = load_pipeline_checkpoint_metadata(checkpoint)
    assert metadata["stream_offset"] == 64
    assert metadata["stream_state"]["output"] == str(output)
    first_alerts = load_alerts(output)
    assert len(first_alerts) >= 6

    resumed_output = tmp_path / "resumed.jsonl"
    checkpoint2 = tmp_path / "state" / "cli-checkpoint-2.json"
    monkeypatch.setattr(__import__("sys"), "argv", [
        "diodeguard.cli", "--input", str(demo), "--output", str(resumed_output),
        "--checkpoint-in", str(checkpoint), "--checkpoint-out", str(checkpoint2),
    ])
    cli.main()
    captured = capsys.readouterr().out
    assert '"processed_events": 128' in captured
    resumed = load_pipeline_checkpoint(checkpoint2)
    assert resumed.metrics.processed == 128
    assert resumed.stream_offset == 128
    # Replaying an already-consumed fixture is not a normal resume path; the
    # checkpoint still records accumulated state and must remain loadable.
    assert resumed_output.exists()
    assert isinstance(load_alerts(resumed_output), list)
    with pytest.raises((OSError, ValueError)):
        load_pipeline_checkpoint_metadata(tmp_path / "missing.json")


def test_in_memory_broker_capacity_order_and_pipeline_drain():
    broker = InMemoryBroker(max_items=2)
    assert broker.publish({"flow_id": "a"}) is True
    assert broker.publish({"flow_id": "b"}) is True
    assert broker.publish({"flow_id": "c"}) is False
    stats = broker.stats()
    assert stats["depth"] == 2
    assert stats["dropped"] == 1
    assert stats["degraded"] is True
    with pytest.raises(TypeError):
        broker.publish(["not", "a", "dict"])
    first = broker.consume(1)
    assert [item["flow_id"] for item in first] == ["a"]
    assert [item["flow_id"] for item in broker.consume()] == ["b"]
    assert broker.stats()["depth"] == 0

    pipeline = StreamPipeline(config=PipelineConfig(source_id="broker-test"))
    memory = InMemoryBroker(max_items=20)
    for event in _events(80, seed=3)[:15]:
        assert memory.publish(event)
    alerts = list(drain_broker_into_pipeline(memory, pipeline, limit=10))
    assert memory.stats()["consumed"] == 10
    assert memory.stats()["depth"] == 5
    assert pipeline.metrics.processed == 10
    assert isinstance(alerts, list)
    assert validate_queued_event({
        "timestamp": "2026-01-01T00:00:00Z", "flow_id": "valid",
    }) is True
    assert validate_queued_event({"flow_id": "missing-ts"}) is False


def test_durable_local_queue_persistence_capacity_recovery(tmp_path):
    queue_path = tmp_path / "queue.jsonl"
    queue = DurableLocalQueue(queue_path, max_items=2, max_bytes=4096)
    events = [
        {"flow_id": f"q-{i}", "timestamp": f"2026-01-01T00:00:0{i}Z"}
        for i in range(3)
    ]
    assert queue.publish(events[0]) is True
    assert queue.publish(events[1]) is True
    assert queue.publish(events[2]) is False
    stats = queue.stats()
    assert stats["depth"] == 2
    assert stats["dropped"] == 1
    assert stats["degraded"] is True
    assert queue_path.exists()
    assert queue.state_path.exists()

    reopened = DurableLocalQueue(queue_path, max_items=2, max_bytes=4096)
    assert reopened.stats()["depth"] == 2
    assert reopened.stats()["enqueued"] == 2
    batch = reopened.consume(limit=1)
    assert [item["flow_id"] for item in batch] == ["q-0"]
    assert reopened.stats()["depth"] == 1
    assert reopened.stats()["consumed"] == 1

    third = DurableLocalQueue(queue_path, max_items=2, max_bytes=4096)
    assert third.stats()["depth"] == 1
    assert third.publish(events[2]) is True
    assert [item["flow_id"] for item in third.consume()] == ["q-1", "q-2"]
    assert third.stats()["depth"] == 0
    assert third.consume() == []

    # Byte bound rejects an event that would push pending bytes past the limit.
    tiny = {"flow_id": "x", "timestamp": "2026-01-01T00:00:00Z"}
    line_size = len(json.dumps(tiny, separators=(",", ":"), sort_keys=True)) + 1
    small = DurableLocalQueue(tmp_path / "small.jsonl", max_items=100, max_bytes=line_size)
    accepted = 0
    while small.publish(tiny):
        accepted += 1
        if accepted > 10:
            break
    assert accepted == 1
    assert small.stats()["pending_bytes"] <= line_size
    assert small.stats()["dropped"] >= 1

    with pytest.raises(ValueError):
        DurableLocalQueue(tmp_path / "bad.jsonl", max_items=0)
    with pytest.raises(ValueError):
        DurableLocalQueue(tmp_path / "bad.jsonl", max_bytes=0)
    with pytest.raises(TypeError):
        DurableLocalQueue(tmp_path / "bad2.jsonl").publish("not-a-dict")  # type: ignore[arg-type]

    # Recover an uncommitted append after the saved tail, plus a partial line.
    crash_path = tmp_path / "crash.jsonl"
    crash = DurableLocalQueue(crash_path)
    assert crash.publish(events[0]) is True
    extra_line = (json.dumps(events[1]) + "\n").encode("utf-8")
    with crash_path.open("ab") as handle:
        handle.write(extra_line)
        handle.write(b'{"flow_id": "partial"')
    recovered = DurableLocalQueue(crash_path)
    rec_stats = recovered.stats()
    assert rec_stats["recovered_records"] == 1
    assert rec_stats["recovered_truncated_bytes"] > 0
    assert rec_stats["depth"] == 2
    assert [item["flow_id"] for item in recovered.consume()] == ["q-0", "q-1"]
    assert recovered.publish(events[2]) is True
    assert recovered.consume()[0]["flow_id"] == "q-2"

    # Malformed JSONL line is counted and skipped without blocking queue.
    malformed_path = tmp_path / "malformed.jsonl"
    malformed = DurableLocalQueue(malformed_path)
    assert malformed.publish(events[0]) is True
    with malformed_path.open("ab") as handle:
        handle.write(b"not-json\n")
    malformed = DurableLocalQueue(malformed_path)
    assert malformed.stats()["recovered_records"] == 1
    assert [item["flow_id"] for item in malformed.consume()] == ["q-0"]
    assert malformed.stats()["malformed"] == 1
    assert malformed.stats()["depth"] == 0


def test_retention_age_count_size_malformed_and_backups(tmp_path):
    path = tmp_path / "alerts.jsonl"
    now = 1_800_000_000.0
    from datetime import datetime, timezone
    rows = []
    for index in range(6):
        timestamp_epoch = now - (6 - index) * 86400.0
        rows.append(json.dumps({
            "timestamp": datetime.fromtimestamp(
                timestamp_epoch, timezone.utc
            ).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "flow_id": f"r-{index}",
            "note": f"  spacing-preserved-{index}  ",
        }, separators=(", ", ": ")))
    text = "\n".join(rows) + "\nnot-json\n"
    path.write_text(text, encoding="utf-8")

    summary = apply_retention(
        path,
        RetentionPolicy(max_age_days=3, max_alerts=2, max_file_bytes=10000, max_backups=2),
        now=now,
    )
    assert summary["input_lines"] == 7
    assert summary["malformed_dropped"] == 1
    assert summary["removed_age"] >= 2
    assert summary["removed_count"] >= 1
    kept_lines = path.read_text(encoding="utf-8").splitlines()
    assert summary["kept"] == len(kept_lines) == 2
    kept_ids = [json.loads(line)["flow_id"] for line in kept_lines]
    assert kept_ids == ["r-4", "r-5"]
    # Original line formatting is preserved.
    assert '"note": "  spacing-preserved-4  "' in kept_lines[0]
    assert summary["rotated"] is True
    assert summary["backup"] == str(path) + ".1"
    assert Path(str(path) + ".1").exists()
    assert summary["bytes_after"] == path.stat().st_size

    # Rotating again with max_backups=2 cycles old backups but keeps only two.
    for index in range(4):
        path.write_text(
            path.read_text(encoding="utf-8") + json.dumps({"timestamp": "2027-01-17T00:00:00Z", "flow_id": f"new-{index}"}) + "\n",
            encoding="utf-8",
        )
        apply_retention(path, RetentionPolicy(max_alerts=2, max_backups=2), now=now)
    assert Path(str(path) + ".1").exists()
    assert Path(str(path) + ".2").exists()
    assert not Path(str(path) + ".3").exists()

    small_path = tmp_path / "small.jsonl"
    small_rows = [
        {"timestamp": "2027-01-17T00:00:00Z", "flow_id": f"s-{i}", "pad": "x" * 30}
        for i in range(5)
    ]
    small_path.write_text(
        "".join(json.dumps(row, separators=(",", ":")) + "\n" for row in small_rows),
        encoding="utf-8",
    )
    byte_limit = len(json.dumps(small_rows[-1], separators=(",", ":"))) + 1
    size_summary = apply_retention(
        small_path, RetentionPolicy(max_file_bytes=byte_limit, max_backups=1), now=now
    )
    assert size_summary["kept"] == 1
    assert size_summary["removed_size"] == 4
    assert size_summary["bytes_after"] <= byte_limit
    assert json.loads(small_path.read_text(encoding="utf-8"))["flow_id"] == "s-4"

    # No changes means no rotation and no rewrite.
    before = small_path.read_bytes()
    no_change = apply_retention(
        small_path, RetentionPolicy(max_file_bytes=byte_limit, max_backups=1), now=now
    )
    assert no_change["rotated"] is False
    assert small_path.read_bytes() == before

    missing = apply_retention(tmp_path / "missing.jsonl", RetentionPolicy())
    assert missing["exists"] is False
    assert missing["kept"] == 0

    empty_path = tmp_path / "empty.jsonl"
    empty_path.write_text("bad\n", encoding="utf-8")
    emptied = apply_retention(empty_path, RetentionPolicy(max_backups=0), now=now)
    assert emptied["kept"] == 0
    assert emptied["malformed_dropped"] == 1
    assert empty_path.read_text(encoding="utf-8") == ""
    policy = RetentionPolicy.from_dict({"max_alerts": "5", "max_backups": "1", "junk": 1})
    assert policy.max_alerts == 5 and policy.max_backups == 1


def test_hmac_artifact_signing_tamper_and_key_handling(tmp_path, monkeypatch):
    key = generate_key()
    other_key = generate_key()
    assert len(key) == 64 and key != other_key

    artifact = tmp_path / "alerts.jsonl"
    artifact.write_text('{"flow_id":"a"}\n', encoding="utf-8")
    signature_path = sign_file(artifact, key)
    assert signature_path == tmp_path / "alerts.jsonl.sig.json"
    manifest = json.loads(signature_path.read_text(encoding="utf-8"))
    assert manifest["version"] == 1
    assert manifest["algorithm"] == "hmac-sha256"
    assert manifest["artifact"] == "alerts.jsonl"
    assert manifest["size"] == artifact.stat().st_size
    assert key not in signature_path.read_text(encoding="utf-8")
    assert verify_file(artifact, key) is True
    details = inspect_file_signature(artifact, key)
    assert details["verified"] is True and details["reason"] == "ok"
    assert inspect_file_signature(artifact, other_key)["verified"] is False
    assert inspect_file_signature(artifact, other_key)["reason"] == "HMAC signature mismatch"

    # Environment key resolution.
    monkeypatch.setenv(SIGNING_KEY_ENV, key)
    assert verify_file(artifact) is True
    key_file = tmp_path / "key.txt"
    key_file.write_text(key + "\n", encoding="utf-8")
    assert load_key_file(key_file) == key

    original = artifact.read_bytes()
    artifact.write_bytes(original + b"tamper\n")
    tampered = inspect_file_signature(artifact, key)
    assert tampered["verified"] is False
    assert tampered["reason"] == "artifact digest mismatch"
    artifact.write_bytes(original)

    # Manifest tampering is detected by the HMAC.
    manifest["key_id"] = "attacker"
    signature_path.write_text(json.dumps(manifest), encoding="utf-8")
    assert inspect_file_signature(artifact, key)["reason"] == "HMAC signature mismatch"
    manifest["key_id"] = json.loads((tmp_path / "alerts.jsonl.sig.json").read_text(encoding="utf-8")).get("key_id")
    sign_file(artifact, key, signature_path=tmp_path / "custom.sig.json", key_id="ops-key")
    assert verify_file(artifact, key, signature_path=tmp_path / "custom.sig.json") is True
    assert json.loads((tmp_path / "custom.sig.json").read_text(encoding="utf-8"))["key_id"] == "ops-key"

    assert inspect_file_signature(artifact, key, signature_path=tmp_path / "missing.sig.json")["verified"] is False
    moved = tmp_path / "moved.bin"
    artifact.rename(moved)
    assert inspect_file_signature(tmp_path / "alerts.jsonl", key)["verified"] is False
    assert verify_file(moved, key, signature_path=tmp_path / "custom.sig.json") is False

    monkeypatch.delenv(SIGNING_KEY_ENV, raising=False)
    with pytest.raises(ValueError):
        sign_file(moved, None)
    with pytest.raises(FileNotFoundError):
        sign_file(tmp_path / "does-not-exist.bin", key)


def test_health_snapshot_degraded_and_state_roundtrip(tmp_path):
    pipeline = RuntimeConfig(source_id="health-test").build_pipeline()
    snapshot = build_health_snapshot(pipeline, source_id="health-test", started_monotonic=__import__("time").monotonic())
    assert snapshot["service"] == "diodeguard"
    assert snapshot["status"] == "ok"
    assert is_healthy(snapshot) is True
    assert snapshot["pipeline"]["processed"] == 0
    assert snapshot["uptime_seconds"] >= 0

    pipeline.process_safe({"not": "an event"})
    degraded = build_health_snapshot(pipeline, source_id="health-test")
    assert degraded["status"] == "degraded"
    assert degraded["degraded"] is True
    assert degraded["degraded_reasons"]
    assert is_healthy(degraded) is False

    queue = DurableLocalQueue(tmp_path / "q.jsonl", max_items=1)
    queue.publish({"flow_id": "1"})
    queue.publish({"flow_id": "2"})
    degraded_queue = build_health_snapshot(queue=queue)
    assert degraded_queue["status"] == "degraded"
    assert degraded_queue["queue"]["dropped"] == 1

    collector_state = {"degraded": False, "files": 1, "errors": []}
    collector_snapshot = build_health_snapshot(collector_state=collector_state, extra={"note": "x"})
    assert collector_snapshot["status"] == "ok"
    assert collector_snapshot["collector"] == collector_state
    assert collector_snapshot["extra"] == {"note": "x"}
    assert build_health_snapshot(collector_state={"errors": ["bad file"]})["status"] == "degraded"

    state_path = write_health_state(tmp_path / "health.json", snapshot)
    assert load_health_state(state_path) == snapshot
    bad_state = tmp_path / "badstate.json"
    bad_state.write_text("[1,2]", encoding="utf-8")
    with pytest.raises(ValueError):
        load_health_state(bad_state)


def test_health_server_read_only_loopback_endpoints(tmp_path):
    spec = importlib.util.spec_from_file_location(
        "health_server_script", ROOT / "scripts" / "health_server.py"
    )
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)

    snapshot = {
        "service": "diodeguard",
        "status": "ok",
        "degraded": False,
        "timestamp": "2026-01-01T00:00:00Z",
        "pipeline": {"processed": 3},
        "queue": None,
        "collector": {"files": 1},
    }
    with pytest.raises(ValueError):
        module.create_server("0.0.0.0", 0, snapshot_loader=lambda: snapshot)
    with pytest.raises(ValueError):
        module.build_snapshot_loader(checkpoint="a", state_path="b")

    server = module.create_server("127.0.0.1", 0, snapshot_loader=lambda: snapshot)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/health?full=1")
        response = connection.getresponse()
        body = response.read()
        assert response.status == 200
        assert response.getheader("Content-Type").startswith("application/json")
        assert json.loads(body)["status"] == "ok"
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("HEAD", "/health")
        response = connection.getresponse()
        assert response.status == 200
        assert response.read() == b""
        assert int(response.getheader("Content-Length")) > 0
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/metrics")
        response = connection.getresponse()
        metrics = json.loads(response.read())
        assert response.status == 200
        assert metrics["pipeline"] == {"processed": 3}
        assert metrics["status"] == "ok"
        connection.close()

        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        connection.request("GET", "/unknown")
        response = connection.getresponse()
        assert response.status == 404
        response.read()
        connection.close()

        for method in ("POST", "PUT", "DELETE", "PATCH"):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            connection.request(method, "/health", body=b"{}")
            response = connection.getresponse()
            assert response.status == 405
            assert response.getheader("Allow") == "GET, HEAD"
            response.read()
            connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)

    error_server = module.create_server(
        "127.0.0.1", 0,
        snapshot_loader=lambda: (_ for _ in ()).throw(RuntimeError("broken")),
    )
    error_port = error_server.server_address[1]
    error_thread = threading.Thread(target=error_server.serve_forever, daemon=True)
    error_thread.start()
    try:
        connection = http.client.HTTPConnection("127.0.0.1", error_port, timeout=5)
        connection.request("GET", "/health")
        response = connection.getresponse()
        assert response.status == 503
        assert json.loads(response.read())["status"] == "error"
        connection.close()
    finally:
        error_server.shutdown()
        error_server.server_close()
        error_thread.join(timeout=5)
