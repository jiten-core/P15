from __future__ import annotations

import csv
import importlib.util
import io
import json
import logging
from pathlib import Path
import subprocess
import sys

import pytest

from diodeguard.alerts import load_alerts
from diodeguard.checkpoint import load_pipeline_checkpoint
from diodeguard.config import RuntimeConfig
from diodeguard.exporters import (
    CSV_COLUMNS,
    SUPPORTED_EXPORT_FORMATS,
    alert_to_cef,
    alert_to_csv_row,
    alert_to_ecs,
    export_alert_file,
    export_alerts,
    get_exporter,
)
from diodeguard.health import load_health_state
from diodeguard.pipeline import StreamPipeline, run_jsonl
from diodeguard.service import (
    ServiceError,
    SingleInstanceLock,
    configure_logging,
    preflight,
    render_systemd_unit,
    render_windows_service_script,
)
from diodeguard.synthetic import generate_traffic_lines
from diodeguard.worker import WorkerRuntime

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(f"script_{name}", ROOT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _exfil_record(flow_id: str = "e1", second: int = 1) -> dict:
    return {
        "timestamp": f"2026-01-01T00:00:{second:02d}Z",
        "flow_id": flow_id,
        "src_ip": "198.51.100.1",
        "dst_ip": "203.0.113.1",
        "src_port": 40000,
        "dst_port": 443,
        "protocol": "TCP",
        "packets": 150,
        "bytes_out": 200000,
        "bytes_in": 100,
        "duration_ms": 4000,
        "direction": "observed",
        "event_type": "flow",
    }


def _demo_alerts() -> list[dict]:
    pipeline = StreamPipeline()
    alerts = list(run_jsonl(generate_traffic_lines(128, seed=5), pipeline))
    assert len(alerts) >= 6
    assert {alert["threat_class"] for alert in alerts} == {
        "ddos", "reconnaissance", "c2_beaconing", "dga_dns_tunnelling",
        "encrypted_session_anomaly", "data_exfiltration",
    }
    return alerts


def test_local_siem_exporters_formats_append_and_cli(tmp_path, monkeypatch, capsys):
    alerts = _demo_alerts()
    for format_name in SUPPORTED_EXPORT_FORMATS:
        output = tmp_path / f"siem-{format_name}.out"
        written = export_alerts(alerts, output, format=format_name, append=False)
        assert written == len(alerts)
        text = output.read_text(encoding="utf-8")
        lines = text.splitlines()
        if format_name == "csv":
            rows = list(csv.reader(io.StringIO(text)))
            assert rows[0] == list(CSV_COLUMNS)
            assert len(rows) == len(alerts) + 1
            assert all(len(row) == len(CSV_COLUMNS) for row in rows)
            evidence = json.loads(rows[1][CSV_COLUMNS.index("evidence_features")])
            assert isinstance(evidence, dict)
        else:
            assert len(lines) == len(alerts)
        if format_name == "cef":
            assert all(line.startswith("CEF:0|DiodeGuard|DiodeGuard|1.0|") for line in lines)
            assert any("cs1Label=ThreatClass" in line for line in lines)
            assert any("cs7Label=MetadataOnly" in line for line in lines)
            assert any("cs8Label=PayloadDecrypted" in line for line in lines)
        elif format_name == "ecs":
            parsed = [json.loads(line) for line in lines]
            assert all(item["event"]["kind"] == "alert" for item in parsed)
            assert all(item["event"]["dataset"] == "diodeguard.alert" for item in parsed)
            assert all(item["rule"]["id"] for item in parsed)
            assert any(
                item["threat"]["indicator"]["name"] == "encrypted_session_anomaly"
                and item["diodeguard"]["evidence"].get("payload_decrypted") is False
                for item in parsed
            )
            assert any(
                item["threat"]["indicator"]["name"] == "dga_dns_tunnelling"
                and item["diodeguard"]["evidence"].get("metadata_only") is True
                for item in parsed
            )
        elif format_name == "jsonl":
            assert [json.loads(line) for line in lines] == alerts

    # Append leaves CSV header single and overwrite truncates.
    csv_path = tmp_path / "append.csv"
    export_alerts(alerts[:2], csv_path, format="csv", append=False)
    export_alerts(alerts[2:4], csv_path, format="csv", append=True)
    rows = list(csv.reader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
    assert len(rows) == 5
    assert rows[0] == list(CSV_COLUMNS)
    assert rows.count(list(CSV_COLUMNS)) == 1
    assert export_alerts(alerts[:1], csv_path, format="csv", append=False) == 1
    rows = list(csv.reader(io.StringIO(csv_path.read_text(encoding="utf-8"))))
    assert len(rows) == 2

    # CEF/ECS field escaping and missing values.
    weird = {
        "timestamp": "2026-01-01T00:00:00Z",
        "flow_id": "f|1",
        "threat_class": "weird|class",
        "detector_id": "detector\\id",
        "severity": "high",
        "confidence": 0.75,
        "model_version": "rules-v1",
        "confidence_semantics": "heuristic_score_uncalibrated",
        "explanation": "line1\nline2",
        "src_ip": "198.51.100.1",
        "dst_ip": "203.0.113.1",
        "evidence_features": {"metadata_only": True, "payload_decrypted": False},
    }
    cef = alert_to_cef(weird)
    assert "\n" not in cef
    assert "detector\\\\id" in cef
    assert "weird\\|class" in cef
    assert "line1\\nline2" in cef
    ecs = alert_to_ecs(weird)
    assert ecs["event"]["id"] == "f|1"
    assert ecs["diodeguard"]["evidence"]["metadata_only"] is True
    row = alert_to_csv_row(weird)
    assert len(row) == len(CSV_COLUMNS)
    assert json.loads(row[CSV_COLUMNS.index("evidence_features")]) == weird["evidence_features"]
    with pytest.raises(ValueError):
        get_exporter("netflow")
    with pytest.raises(ValueError):
        export_alerts(alerts, tmp_path / "bad.out", format="bad")

    # File-to-file exporter summary and CLI.
    alert_file = tmp_path / "alerts.jsonl"
    export_alerts(alerts, alert_file, format="jsonl", append=False)
    assert len(load_alerts(alert_file)) == len(alerts)
    summary = export_alert_file(alert_file, tmp_path / "from-file.cef", format="cef")
    assert summary["alerts_read"] == len(alerts)
    assert summary["alerts_written"] == len(alerts)
    assert summary["passive_only"] is True
    assert summary["local_file_only"] is True
    assert (tmp_path / "from-file.cef").read_text(encoding="utf-8").count("CEF:0|") == len(alerts)

    module = _load_script("export_alerts.py")
    cli_output = tmp_path / "cli.ecs"
    monkeypatch.setattr(sys, "argv", [
        "export_alerts.py", "--input", str(alert_file),
        "--output", str(cli_output), "--format", "ecs",
    ])
    module.main()
    cli_summary = json.loads(capsys.readouterr().out)
    assert cli_summary["format"] == "ecs"
    assert cli_summary["alerts_written"] == len(alerts)
    assert len(cli_output.read_text(encoding="utf-8").splitlines()) == len(alerts)


def _service_config(tmp_path: Path, **overrides) -> RuntimeConfig:
    spool = tmp_path / "spool"
    spool.mkdir(exist_ok=True)
    values = {
        "source_id": "service-test",
        "spool_dir": str(spool),
        "alerts_path": str(tmp_path / "state" / "alerts.jsonl"),
        "checkpoint_path": str(tmp_path / "state" / "pipeline.json"),
        "collector_checkpoint_path": str(tmp_path / "state" / "collector.json"),
        "health_state_path": str(tmp_path / "state" / "health.json"),
        "log_path": str(tmp_path / "logs" / "worker.log"),
        "lock_path": str(tmp_path / "state" / "worker.lock"),
        "siem_export_path": str(tmp_path / "exports" / "alerts.cef"),
        "siem_export_format": "cef",
        "min_free_bytes": 1,
        "poll_seconds": 0.0,
    }
    values.update(overrides)
    return RuntimeConfig(**values)


def test_service_preflight_passes_reports_errors_and_renders_units(tmp_path):
    config = _service_config(tmp_path)
    report = preflight(config)
    assert report["ok"] is True
    assert report["errors"] == []
    assert report["warnings"] == []
    assert report["service_name"] == "diodeguard"
    assert report["min_free_bytes"] == 1
    checks = {item["name"]: item for item in report["checks"]}
    for name in (
        "spool_dir", "alerts_path", "checkpoint_path", "collector_checkpoint_path",
        "health_state_path", "log_path", "lock_path", "siem_export_path", "disk_free",
    ):
        assert checks[name]["ok"] is True, (name, checks[name])

    missing_spool = _service_config(tmp_path, spool_dir=str(tmp_path / "no-such-spool"))
    bad = preflight(missing_spool)
    assert bad["ok"] is False
    assert any("spool_dir" in error for error in bad["errors"])
    low_disk = preflight(config, min_free_bytes=1 << 62)
    assert low_disk["ok"] is False
    assert any("disk_free" in error for error in low_disk["errors"])

    no_source = preflight(RuntimeConfig())
    assert no_source["ok"] is False
    assert any("input_source" in error for error in no_source["errors"])
    assert len(no_source["warnings"]) >= 2

    unit = render_systemd_unit(
        config,
        tmp_path / "runtime.json",
        python_executable="/usr/bin/python3",
        working_directory=tmp_path / "app",
        service_name="diodeguard-test",
        user="diodeguard",
        group="diodeguard",
    )
    assert "[Unit]" in unit
    assert "Description=DiodeGuard passive metadata worker (diodeguard-test)" in unit
    assert "WorkingDirectory=" + str((tmp_path / "app").resolve()) in unit
    exec_lines = [line for line in unit.splitlines() if line.startswith("ExecStart=")]
    assert len(exec_lines) == 1
    assert "/usr/bin/python3" in exec_lines[0]
    assert "run_worker.py" in exec_lines[0]
    assert "--config" in exec_lines[0] and "--forever" in exec_lines[0]
    assert "Restart=on-failure" in unit
    assert "TimeoutStopSec=30" in unit
    assert "KillSignal=SIGTERM" in unit
    assert "NoNewPrivileges=true" in unit
    assert "ProtectSystem=strict" in unit
    assert "UMask=0077" in unit
    assert "User=diodeguard" in unit and "Group=diodeguard" in unit
    read_lines = [line for line in unit.splitlines() if line.startswith("ReadOnlyPaths=")]
    assert len(read_lines) == 1 and str((tmp_path / "spool").resolve()) in read_lines[0]
    write_lines = [line for line in unit.splitlines() if line.startswith("ReadWritePaths=")]
    assert len(write_lines) == 1
    assert str((tmp_path / "state").resolve()) in write_lines[0]
    assert str((tmp_path / "logs").resolve()) in write_lines[0]
    assert "[Install]" in unit and "WantedBy=multi-user.target" in unit

    ps1 = render_windows_service_script(
        config,
        tmp_path / "runtime.json",
        python_executable=r"C:\Python311\python.exe",
        working_directory=tmp_path / "o'brien app",
        service_name="DiodeGuard Test",
    )
    assert "#Requires -RunAsAdministrator" in ps1
    assert "$serviceName = 'DiodeGuard Test'" in ps1
    assert "C:\\Python311\\python.exe" in ps1
    assert "o''brien app" in ps1
    assert "New-Service -Name $serviceName" in ps1
    assert "StartupType Automatic" in ps1
    assert "Start-Service -Name $serviceName" in ps1
    assert "--forever" in ps1
    assert "sc.exe failure" in ps1


def test_preflight_and_render_service_cli_scripts(tmp_path, monkeypatch, capsys):
    config = _service_config(tmp_path)
    config_path = tmp_path / "runtime.json"
    config_path.write_text(json.dumps(config.to_dict(), indent=2), encoding="utf-8")

    preflight_module = _load_script("preflight.py")
    monkeypatch.setattr(sys, "argv", [
        "preflight.py", "--config", str(config_path), "--min-free-bytes", "1",
    ])
    preflight_module.main()
    output = json.loads(capsys.readouterr().out)
    assert output["ok"] is True

    monkeypatch.setattr(sys, "argv", [
        "preflight.py", "--config", str(config_path),
        "--spool-dir", str(tmp_path / "missing-spool"),
    ])
    with pytest.raises(SystemExit) as excinfo:
        preflight_module.main()
    assert excinfo.value.code == 1
    failed = json.loads(capsys.readouterr().out)
    assert failed["ok"] is False

    render_module = _load_script("render_service.py")
    unit_path = tmp_path / "diodeguard.service"
    monkeypatch.setattr(sys, "argv", [
        "render_service.py", "--config", str(config_path), "--output", str(unit_path),
        "--kind", "systemd", "--service-name", "diodeguard-test",
        "--python", "/usr/bin/python3", "--working-directory", str(tmp_path),
        "--user", "diodeguard",
    ])
    render_module.main()
    summary = json.loads(capsys.readouterr().out)
    assert summary["kind"] == "systemd"
    assert summary["installed"] is False
    assert summary["elevated"] is False
    assert summary["preflight_ok"] is True
    assert "ExecStart=" in unit_path.read_text(encoding="utf-8")

    ps1_path = tmp_path / "install-service.ps1"
    monkeypatch.setattr(sys, "argv", [
        "render_service.py", "--config", str(config_path), "--output", str(ps1_path),
        "--kind", "windows",
    ])
    render_module.main()
    capsys.readouterr()
    assert "New-Service" in ps1_path.read_text(encoding="utf-8")

    bad_config = replace_config_path(config, spool_dir=str(tmp_path / "absent-spool"))
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps(bad_config.to_dict()), encoding="utf-8")
    blocked_output = tmp_path / "blocked.service"
    monkeypatch.setattr(sys, "argv", [
        "render_service.py", "--config", str(bad_path), "--output", str(blocked_output),
        "--kind", "systemd",
    ])
    with pytest.raises(SystemExit) as excinfo:
        render_module.main()
    assert excinfo.value.code == 2
    assert not blocked_output.exists()
    capsys.readouterr()
    monkeypatch.setattr(sys, "argv", [
        "render_service.py", "--config", str(bad_path), "--output", str(blocked_output),
        "--kind", "systemd", "--skip-preflight",
    ])
    render_module.main()
    summary = json.loads(capsys.readouterr().out)
    assert summary["preflight_ok"] is False
    assert blocked_output.exists()


def replace_config_path(config: RuntimeConfig, **overrides) -> RuntimeConfig:
    values = config.to_dict()
    values.update(overrides)
    return RuntimeConfig.from_dict(values)


def test_single_instance_lock_in_process_and_cross_process(tmp_path):
    lock_path = tmp_path / "state" / "worker.lock"
    with SingleInstanceLock(lock_path) as lock:
        assert lock.acquired is True
        assert lock_path.exists()
        with pytest.raises(ServiceError):
            SingleInstanceLock(lock_path).acquire()
        code = (
            "import sys\n"
            f"sys.path.insert(0, {str(ROOT)!r})\n"
            "from diodeguard.service import SingleInstanceLock, ServiceError\n"
            f"lock = SingleInstanceLock({str(lock_path)!r})\n"
            "try:\n"
            "    lock.acquire()\n"
            "except ServiceError:\n"
            "    print('LOCKED')\n"
            "else:\n"
            "    lock.release()\n"
            "    print('ACQUIRED')\n"
        )
        blocked = subprocess.run(
            [sys.executable, "-c", code], capture_output=True, text=True, timeout=30
        )
        assert blocked.returncode == 0, blocked.stderr
        assert blocked.stdout.strip() == "LOCKED"
    assert lock.acquired is False
    free = subprocess.run(
        [sys.executable, "-c", code], capture_output=True, text=True, timeout=30
    )
    assert free.returncode == 0, free.stderr
    assert free.stdout.strip() == "ACQUIRED"
    with SingleInstanceLock(lock_path) as reacquired:
        assert reacquired.acquired is True


def test_configure_logging_rotating_file_and_handler_reset(tmp_path):
    first_log = tmp_path / "logs" / "first.log"
    second_log = tmp_path / "logs" / "second.log"
    logger = configure_logging(
        level="DEBUG", log_path=first_log, max_bytes=1024, backup_count=2
    )
    try:
        logger.info("first-log-message")
        for handler in logger.handlers:
            handler.flush()
        text = first_log.read_text(encoding="utf-8")
        assert "INFO diodeguard first-log-message" in text
        reconfigured = configure_logging(level="INFO", log_path=second_log)
        assert reconfigured is logger
        logger.info("second-log-message")
        for handler in logger.handlers:
            handler.flush()
        assert "second-log-message" not in first_log.read_text(encoding="utf-8")
        assert "second-log-message" in second_log.read_text(encoding="utf-8")
    finally:
        for handler in list(logger.handlers):
            logger.removeHandler(handler)
            handler.close()


def test_worker_low_disk_guard_siem_export_and_resilience(tmp_path):
    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "events.jsonl").write_text(
        json.dumps(_exfil_record()) + "\n", encoding="utf-8"
    )
    state = tmp_path / "state"
    base_values = {
        "source_id": "worker-guard",
        "spool_dir": str(spool),
        "alerts_path": str(state / "alerts.jsonl"),
        "checkpoint_path": str(state / "pipeline.json"),
        "collector_checkpoint_path": str(state / "collector.json"),
        "health_state_path": str(state / "health.json"),
        "poll_seconds": 0.0,
    }
    low_config = RuntimeConfig(min_free_bytes=1 << 62, **base_values)
    low_worker = WorkerRuntime(low_config)
    skipped = low_worker.run_once()
    assert skipped["skipped"] == "low_disk"
    assert skipped["alerts_written"] == 0
    assert skipped["processed_events"] == 0
    assert skipped["pipeline"]["processed"] == 0
    assert skipped["errors"] and "low disk" in skipped["errors"][0]
    assert skipped["health"]["status"] == "degraded"
    assert skipped["health"]["degraded"] is True
    assert skipped["health"]["extra"]["skipped"] == "low_disk"
    assert skipped["checkpoint"] is None
    assert not (state / "alerts.jsonl").exists()
    assert not (state / "pipeline.json").exists()
    persisted_health = load_health_state(state / "health.json")
    assert persisted_health["degraded"] is True
    assert persisted_health["extra"]["skipped"] == "low_disk"

    normal_config = RuntimeConfig(min_free_bytes=0, **base_values)
    recovered = WorkerRuntime(normal_config)
    first = recovered.run_once()
    assert first["skipped"] is None
    assert first["alerts_written"] == 1
    assert first["processed_events"] == 1
    assert first["errors"] == []
    assert first["health"]["status"] == "ok"
    assert first["health"]["degraded"] is False
    assert first["disk"]["ok"] is True
    assert first["checkpoint"] == str(state / "pipeline.json")
    assert len(load_alerts(state / "alerts.jsonl")) == 1
    assert load_pipeline_checkpoint(state / "pipeline.json").metrics.processed == 1
    assert load_health_state(state / "health.json")["status"] == "ok"

    # Worker SIEM export writes local CEF once per emitted alert batch.
    spool2 = tmp_path / "spool2"
    spool2.mkdir()
    (spool2 / "events.jsonl").write_text(
        json.dumps(_exfil_record("e2", 2)) + "\n", encoding="utf-8"
    )
    export_path = tmp_path / "siem" / "alerts.cef"
    export_config = RuntimeConfig(
        source_id="worker-export",
        spool_dir=str(spool2),
        alerts_path=str(tmp_path / "export-state" / "alerts.jsonl"),
        checkpoint_path=str(tmp_path / "export-state" / "pipeline.json"),
        collector_checkpoint_path=str(tmp_path / "export-state" / "collector.json"),
        health_state_path=str(tmp_path / "export-state" / "health.json"),
        siem_export_path=str(export_path),
        siem_export_format="cef",
        siem_export_append=True,
        poll_seconds=0.0,
    )
    export_worker = WorkerRuntime(export_config)
    exported = export_worker.run_once()
    assert exported["alerts_written"] == 1
    assert exported["export"] == {
        "path": str(export_path), "format": "cef", "alerts_written": 1,
    }
    assert export_path.read_text(encoding="utf-8").count("CEF:0|DiodeGuard|") == 1
    again = export_worker.run_once()
    assert again["alerts_written"] == 0
    assert again["export"] is None
    assert export_path.read_text(encoding="utf-8").count("CEF:0|DiodeGuard|") == 1

    # Alert write failures are contained, checkpointing and health still report.
    spool3 = tmp_path / "spool3"
    spool3.mkdir()
    (spool3 / "events.jsonl").write_text(
        json.dumps(_exfil_record("e3", 3)) + "\n", encoding="utf-8"
    )
    alerts_dir = tmp_path / "alerts-is-a-directory"
    alerts_dir.mkdir()
    failing_config = RuntimeConfig(
        source_id="worker-resilient",
        spool_dir=str(spool3),
        alerts_path=str(alerts_dir),
        checkpoint_path=str(tmp_path / "resilient-state" / "pipeline.json"),
        collector_checkpoint_path=str(tmp_path / "resilient-state" / "collector.json"),
        health_state_path=str(tmp_path / "resilient-state" / "health.json"),
        poll_seconds=0.0,
    )
    failing = WorkerRuntime(failing_config).run_once()
    assert failing["alerts_written"] == 0
    assert any("alert write failed" in error for error in failing["errors"])
    assert failing["health"]["status"] == "degraded"
    assert failing["health"]["degraded"] is True
    assert failing["processed_events"] == 1
    assert load_pipeline_checkpoint(failing_config.checkpoint_path).metrics.processed == 1
    assert load_health_state(failing_config.health_state_path)["degraded"] is True


def test_runtime_config_service_siem_fields_validation_and_env(monkeypatch):
    config = RuntimeConfig.from_dict({
        "source_id": "cfg-test",
        "log_level": "debug",
        "log_path": "var/logs/worker.log",
        "log_max_bytes": "2048",
        "log_backup_count": "2",
        "lock_path": "var/state/worker.lock",
        "min_free_bytes": "4096",
        "siem_export_path": "var/siem/alerts.cef",
        "siem_export_format": "ecs",
        "siem_export_append": "false",
    })
    assert config.log_level == "debug"
    assert config.log_path == "var/logs/worker.log"
    assert config.log_max_bytes == 2048
    assert config.log_backup_count == 2
    assert config.lock_path == "var/state/worker.lock"
    assert config.min_free_bytes == 4096
    assert config.siem_export_path == "var/siem/alerts.cef"
    assert config.siem_export_format == "ecs"
    assert config.siem_export_append is False

    env_config = RuntimeConfig.from_env({
        "DIODEGUARD_MIN_FREE_BYTES": "8192",
        "DIODEGUARD_LOG_PATH": "logs/env.log",
        "DIODEGUARD_SIEM_EXPORT_PATH": "exports/env.jsonl",
        "DIODEGUARD_SIEM_EXPORT_FORMAT": "jsonl",
        "DIODEGUARD_SIEM_EXPORT_APPEND": "0",
        "DIODEGUARD_LOCK_PATH": "none",
    })
    assert env_config.min_free_bytes == 8192
    assert env_config.log_path == "logs/env.log"
    assert env_config.siem_export_path == "exports/env.jsonl"
    assert env_config.siem_export_append is False
    assert env_config.lock_path is None

    with pytest.raises(ValueError):
        RuntimeConfig(log_max_bytes=1023)
    with pytest.raises(ValueError):
        RuntimeConfig(log_backup_count=-1)
    with pytest.raises(ValueError):
        RuntimeConfig(min_free_bytes=-1)
    with pytest.raises(ValueError):
        RuntimeConfig(siem_export_format="netflow")
    with pytest.raises(ValueError):
        RuntimeConfig.from_dict({"siem_export_append": "maybe"})
    with pytest.raises(ValueError):
        RuntimeConfig.from_dict({"min_free_bytes": "lots"})


def test_worker_unexpected_stage_errors_are_contained_and_degrade_health(tmp_path, monkeypatch):
    import diodeguard.worker as worker_module

    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "events.jsonl").write_text(
        json.dumps(_exfil_record("e-err")) + "\n", encoding="utf-8"
    )
    state_dir = tmp_path / "state"
    config = RuntimeConfig(
        source_id="worker-errors",
        spool_dir=str(spool),
        alerts_path=str(state_dir / "alerts.jsonl"),
        checkpoint_path=str(state_dir / "pipeline.json"),
        collector_checkpoint_path=str(state_dir / "collector.json"),
        health_state_path=str(state_dir / "health.json"),
        siem_export_path=str(tmp_path / "siem" / "alerts.cef"),
        poll_seconds=0.0,
    )

    def failing_health_write(path, snapshot):
        raise RuntimeError("simulated health write failure")

    worker = worker_module.WorkerRuntime(config)
    monkeypatch.setattr(worker_module, "write_health_state", failing_health_write)
    result = worker.run_once()
    assert result["alerts_written"] == 1
    assert result["processed_events"] == 1
    assert result["checkpoint"] == config.checkpoint_path
    assert any("health state write failed" in err for err in result["errors"])
    assert result["health"]["status"] == "degraded"
    assert result["health"]["degraded"] is True
    assert any(
        "health state write failed" in reason
        for reason in result["health"]["degraded_reasons"]
    )
    assert any(
        "health state write failed" in err
        for err in result["health"]["extra"]["errors"]
    )
    assert result["export"]["alerts_written"] == 1
    assert len(load_alerts(config.alerts_path)) == 1
    assert load_pipeline_checkpoint(config.checkpoint_path).metrics.processed == 1
    assert not (state_dir / "health.json").exists()

    # Unexpected input-processing failure is reported without losing health/checkpoint.
    def failing_collector(collector, pipeline):
        raise RuntimeError("simulated collector failure")
        yield  # pragma: no cover

    second_spool = tmp_path / "spool2"
    second_spool.mkdir()
    (second_spool / "events.jsonl").write_text(
        json.dumps(_exfil_record("e-err-2", 2)) + "\n", encoding="utf-8"
    )
    second_state = tmp_path / "state2"
    second_config = replace_config_path(
        config,
        spool_dir=str(second_spool),
        alerts_path=str(second_state / "alerts.jsonl"),
        checkpoint_path=str(second_state / "pipeline.json"),
        collector_checkpoint_path=str(second_state / "collector.json"),
        health_state_path=str(second_state / "health.json"),
        siem_export_path=None,
    )
    second = worker_module.WorkerRuntime(second_config)
    monkeypatch.setattr(worker_module, "write_health_state", lambda path, snapshot: None)
    monkeypatch.setattr(worker_module, "run_collector", failing_collector)
    failed = second.run_once()
    assert failed["processed_events"] == 0
    assert failed["alerts_written"] == 0
    assert failed["checkpoint"] == second_config.checkpoint_path
    assert any("input processing failed" in err for err in failed["errors"])
    assert failed["health"]["status"] == "degraded"
    assert failed["health"]["degraded"] is True


def test_run_worker_cli_preflight_locking_logging_and_graceful_wait(tmp_path, monkeypatch, capsys):
    module = _load_script("run_worker.py")
    assert module._wait_or_stop({"requested": True}, 5.0) is True
    assert module._wait_or_stop({"requested": False}, 0.01) is False

    spool = tmp_path / "spool"
    spool.mkdir()
    (spool / "events.jsonl").write_text(
        json.dumps(_exfil_record("cli1")) + "\n", encoding="utf-8"
    )
    config = _service_config(
        tmp_path,
        source_id="worker-cli",
        min_free_bytes=0,
    )
    config_path = tmp_path / "runtime.json"
    config_path.write_text(json.dumps(config.to_dict(), indent=2), encoding="utf-8")

    monkeypatch.setattr(sys, "argv", [
        "run_worker.py", "--config", str(config_path), "--cycles", "1",
    ])
    module.main()
    output = capsys.readouterr().out
    result = json.loads(output.splitlines()[0])
    assert result["cycle"] == 1
    assert result["processed_events"] == 1
    assert result["alerts_written"] == 1
    assert result["degraded"] is False
    assert result["health_status"] == "ok"
    assert result["skipped"] is None
    assert result["errors"] == []
    assert result["checkpoint"] == config.checkpoint_path
    assert Path(config.log_path).read_text(encoding="utf-8").strip() != ""
    assert "worker starting" in Path(config.log_path).read_text(encoding="utf-8")
    assert "single-instance lock released" in Path(config.log_path).read_text(encoding="utf-8")
    assert (tmp_path / "state" / "alerts.jsonl").read_text(encoding="utf-8").strip() != ""
    assert Path(config.siem_export_path).read_text(encoding="utf-8").startswith("CEF:0|")

    # A second instance against the held lock exits non-zero without running.
    with SingleInstanceLock(config.lock_path):
        monkeypatch.setattr(sys, "argv", [
            "run_worker.py", "--config", str(config_path), "--cycles", "1",
        ])
        with pytest.raises(SystemExit) as excinfo:
            module.main()
        assert excinfo.value.code == 3
        err = capsys.readouterr().err
        assert '"status": "locked"' in err

    # Preflight failure prevents startup before acquiring the lock.
    bad_config = replace_config_path(
        config, spool_dir=str(tmp_path / "missing-spool"),
        lock_path=str(tmp_path / "state" / "unused.lock"),
    )
    bad_path = tmp_path / "bad-runtime.json"
    bad_path.write_text(json.dumps(bad_config.to_dict()), encoding="utf-8")
    monkeypatch.setattr(sys, "argv", [
        "run_worker.py", "--config", str(bad_path), "--cycles", "1",
    ])
    with pytest.raises(SystemExit) as excinfo:
        module.main()
    assert excinfo.value.code == 2
    err = capsys.readouterr().err
    assert '"ok": false' in err
    assert not Path(bad_config.lock_path).exists()


def test_advisory_mitigation_rule_pack_is_offline_only():
    from diodeguard.exporters import build_mitigation_rule_pack, format_advisory_mitigation

    alerts = [
        {
            "flow_id": "ddos-1",
            "threat_class": "ddos",
            "severity": "high",
            "confidence": 0.91,
            "src_ip": "198.51.100.10",
            "dst_ip": "203.0.113.5",
        },
        {
            "flow_id": "ddos-dup",
            "threat_class": "ddos",
            "severity": "high",
            "confidence": 0.92,
            "src_ip": "198.51.100.10",
            "dst_ip": "203.0.113.5",
        },
        {
            "flow_id": "c2-1",
            "threat_class": "c2_beaconing",
            "severity": "medium",
            "confidence": 0.78,
            "src_ip": "198.51.100.20",
            "dst_ip": "203.0.113.99",
        },
    ]
    rec = format_advisory_mitigation(alerts[0])
    assert rec["advisory_only"] is True
    assert rec["executed"] is False
    assert rec["inline_enforcement"] is False
    assert "nft add rule" in rec["suggested_nftables"]
    assert "iptables -A FORWARD" in rec["suggested_iptables"]
    assert "alert ip" in rec["suggested_suricata"]
    assert "New-NetFirewallRule" in rec["suggested_windows_firewall"]

    pack = build_mitigation_rule_pack(alerts)
    assert pack["advisory_only"] is True
    assert pack["executed"] is False
    assert pack["rule_count"] == 2
    assert "sid:9000001" in pack["suricata_rules"]
    assert "sid:9000002" in pack["suricata_rules"]
