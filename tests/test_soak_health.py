from __future__ import annotations

import http.client
import importlib.util
import json
import os
from pathlib import Path
import shutil
import ssl
import subprocess
import sys
import threading

import pytest

from diodeguard.soak import SOAK_VERSION, run_soak

ROOT = Path(__file__).resolve().parents[1]


def _load_script(name: str):
    spec = importlib.util.spec_from_file_location(f"script_{name}", ROOT / "scripts" / name)
    module = importlib.util.module_from_spec(spec)
    assert spec is not None and spec.loader is not None
    spec.loader.exec_module(module)
    return module


def _start_server(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return thread


def _stop_server(server, thread):
    server.shutdown()
    server.server_close()
    thread.join(timeout=5)


def _request(port: int, method: str, path: str, *, headers=None, body=None, https=None):
    if https is not None:
        connection = http.client.HTTPSConnection(
            "127.0.0.1", port, timeout=5, context=https
        )
    else:
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read()
        return response.status, dict(response.getheaders()), payload
    finally:
        connection.close()


# --------------------------------------------------------------------- soak


def test_soak_report_invariants_bounded_state_and_continuity():
    report = run_soak(200, seed=7, restore_at=100)
    assert report["soak_version"] == SOAK_VERSION
    assert report["ok"] is True
    assert report["synthetic"] is True
    assert report["passive_only"] is True
    assert "synthetic" in report["disclosure"].lower()
    assert "not production" in report["disclosure"].lower()

    parameters = report["parameters"]
    assert parameters["events"] == 200
    assert parameters["seed"] == 7
    assert parameters["restore_at"] == 100
    assert parameters["source_id"] == "soak-synthetic"

    latency = report["latency_ms"]
    assert latency["samples"] == 200
    for key in ("p50", "p95", "p99", "max", "mean"):
        assert isinstance(latency[key], (int, float)) and latency[key] >= 0
    assert latency["p50"] <= latency["p95"] <= latency["p99"] <= latency["max"]
    assert report["throughput_events_per_second"] > 0

    memory = report["memory"]
    assert memory["tracemalloc_peak_bytes"] >= memory["tracemalloc_current_bytes"] >= 0
    assert memory["peak_kb"] >= memory["current_kb"] >= 0

    state = report["bounded_state"]
    assert state["within_limits"] is True
    tracked = state["tracked"]
    limits = state["limits"]
    assert tracked["events"] <= limits["max_events"]
    assert tracked["pairs"] <= limits["max_keys"]
    assert tracked["dedup_keys"] <= limits["max_dedup_keys"]
    assert tracked["buffer_items"] <= limits["max_buffer"]
    assert tracked["events"] == 200

    checkpoint = report["checkpoint"]
    assert checkpoint["saved"] is True
    assert checkpoint["bytes"] > 0
    assert checkpoint["restore_at"] == 100
    assert checkpoint["restored_processed"] == 100
    assert checkpoint["restored_stream_offset"] == 100
    assert checkpoint["state_preserved"] is True
    assert checkpoint["continuity_ok"] is True
    assert checkpoint["digests_match"] is True
    assert checkpoint["metrics_match"] is True
    assert checkpoint["error"] is None
    assert len(checkpoint["baseline_alert_digest"]) == 64
    assert checkpoint["baseline_alert_digest"] == checkpoint["soak_alert_digest"]
    assert checkpoint["baseline_metrics"] == checkpoint["soak_metrics"]

    alerts = report["alerts"]
    assert alerts["count"] == alerts["baseline_count"] == 12
    assert alerts["by_class"] == alerts["baseline_by_class"]
    assert set(alerts["by_class"]) == {
        "c2_beaconing", "data_exfiltration", "ddos",
        "dga_dns_tunnelling", "encrypted_session_anomaly", "reconnaissance",
    }
    assert alerts["suppressed"] > 0

    invariants = report["invariants"]
    assert invariants["ok"] is True
    assert invariants["failure_count"] == 0
    assert invariants["failure_samples"] == []
    assert invariants["alerts_checked"] == alerts["count"]
    assert invariants["passive_only"] is True
    assert invariants["read_only_ingest"] is True
    assert invariants["metadata_only_dns_tls"] is True
    assert invariants["no_payload_fields"] is True


def test_soak_is_deterministic_and_handles_boundary_restore_points():
    first = run_soak(120, seed=11)
    second = run_soak(120, seed=11)
    assert first["alerts"] == second["alerts"]
    assert first["checkpoint"]["baseline_alert_digest"] == second["checkpoint"]["baseline_alert_digest"]
    assert first["checkpoint"]["baseline_metrics"] == second["checkpoint"]["baseline_metrics"]
    assert first["checkpoint"]["digests_match"] is True

    at_start = run_soak(60, seed=3, restore_at=0)
    assert at_start["ok"] is True
    assert at_start["checkpoint"]["restored_processed"] == 0
    assert at_start["checkpoint"]["continuity_ok"] is True

    at_end = run_soak(60, seed=3, restore_at=60)
    assert at_end["ok"] is True
    assert at_end["checkpoint"]["restored_processed"] == 60
    assert at_end["checkpoint"]["continuity_ok"] is True
    assert at_end["alerts"] == at_start["alerts"]


def test_soak_state_eviction_stays_bounded_and_invariants_hold():
    report = run_soak(
        240, seed=5, max_events=16, max_keys=16, max_fanout=8,
    )
    assert report["invariants"]["ok"] is True
    assert report["checkpoint"]["continuity_ok"] is True
    state = report["bounded_state"]
    assert state["within_limits"] is True
    assert state["limits"]["max_events"] == 16
    assert state["limits"]["max_keys"] == 16
    assert state["limits"]["max_fanout"] == 8
    assert state["tracked"]["events"] <= 16
    assert state["tracked"]["pairs"] <= 16
    assert state["evictions"]["features_evictions"] > 0
    assert state["tracked"]["dns_ngrams"] <= state["limits"]["max_dns_ngrams"]


def test_soak_rejects_invalid_parameters():
    with pytest.raises(ValueError):
        run_soak(1)
    with pytest.raises(ValueError):
        run_soak(20, restore_at=-1)
    with pytest.raises(ValueError):
        run_soak(20, restore_at=21)
    with pytest.raises(ValueError):
        run_soak(20, max_events=0)
    with pytest.raises(ValueError):
        run_soak(20, max_keys=0)
    with pytest.raises(ValueError):
        run_soak(20, max_fanout=0)


def test_soak_test_cli_writes_report_and_fails_on_bad_arguments(tmp_path, monkeypatch, capsys):
    module = _load_script("soak_test.py")
    output = tmp_path / "soak.json"
    monkeypatch.setattr(sys, "argv", [
        "soak_test.py", "--events", "80", "--seed", "4", "--max-events", "64",
        "--max-keys", "64", "--max-fanout", "32", "--restore-at", "40",
        "--output", str(output),
    ])
    module.main()
    printed = json.loads(capsys.readouterr().out)
    saved = json.loads(output.read_text(encoding="utf-8"))
    assert printed["ok"] is True
    assert saved["ok"] is True
    assert saved["parameters"]["events"] == 80
    assert saved["parameters"]["restore_at"] == 40
    assert saved["checkpoint"]["digests_match"] is True

    monkeypatch.setattr(sys, "argv", [
        "soak_test.py", "--events", "10", "--restore-at", "99",
    ])
    with pytest.raises(SystemExit) as excinfo:
        module.main()
    assert excinfo.value.code == 2
    capsys.readouterr()


# ------------------------------------------------------------------- health


def test_health_token_resolution_and_ssl_context_validation(tmp_path):
    module = _load_script("health_server.py")
    assert module.resolve_token(environ={}) is None
    assert module.resolve_token(environ={"DIODEGUARD_HEALTH_TOKEN": "  "}) is None
    assert module.resolve_token(environ={"DIODEGUARD_HEALTH_TOKEN": " env-token "}) == "env-token"
    assert module.resolve_token(token="  arg-token ") == "arg-token"

    token_file = tmp_path / "token.txt"
    token_file.write_text("  file-token\n", encoding="utf-8")
    assert module.resolve_token(token_file=token_file) == "file-token"
    # CLI token takes precedence over environment when provided directly.
    assert module.resolve_token(token="direct", environ={"DIODEGUARD_HEALTH_TOKEN": "env"}) == "direct"

    with pytest.raises(ValueError):
        module.resolve_token(token="a", token_file=token_file)
    with pytest.raises(ValueError):
        module.resolve_token(token="   ")
    with pytest.raises(ValueError):
        module.resolve_token(token="has space")
    with pytest.raises(ValueError):
        module.resolve_token(token="bad\ncontrol")
    with pytest.raises(ValueError):
        module.resolve_token(token_file=tmp_path / "missing-token.txt")
    empty_file = tmp_path / "empty-token.txt"
    empty_file.write_text(" \n", encoding="utf-8")
    with pytest.raises(ValueError):
        module.resolve_token(token_file=empty_file)

    with pytest.raises(ValueError):
        module.build_ssl_context(tmp_path / "missing.crt", tmp_path / "missing.key")
    cert_file = tmp_path / "not-a-cert.pem"
    key_file = tmp_path / "not-a-key.pem"
    cert_file.write_text("not a cert", encoding="utf-8")
    key_file.write_text("not a key", encoding="utf-8")
    with pytest.raises(ValueError):
        module.build_ssl_context(cert_file, key_file)

    snapshot_loader = lambda: {"status": "ok"}  # noqa: E731
    with pytest.raises(ValueError):
        module.create_server("127.0.0.1", 0, snapshot_loader=snapshot_loader, token="  ")
    with pytest.raises(ValueError):
        module.create_server("127.0.0.1", 0, snapshot_loader=snapshot_loader, token="bad token")
    with pytest.raises(ValueError):
        module.create_server("127.0.0.1", 0, snapshot_loader=snapshot_loader, token=123)
    with pytest.raises(ValueError):
        module.create_server("0.0.0.0", 0, snapshot_loader=snapshot_loader)


def test_health_server_bearer_auth_enforced_read_only():
    module = _load_script("health_server.py")
    snapshot = {
        "service": "diodeguard",
        "status": "ok",
        "degraded": False,
        "timestamp": "2026-01-01T00:00:00Z",
        "pipeline": {"processed": 5},
        "queue": None,
        "collector": {"files": 1},
    }
    token = "local-secret-token"
    server = module.create_server(
        "127.0.0.1", 0, snapshot_loader=lambda: snapshot, token=token
    )
    assert server.token_required is True
    assert server.scheme == "http"
    port = server.server_address[1]
    thread = _start_server(server)
    authorized = {"Authorization": f"Bearer {token}"}
    try:
        for method, path in (("GET", "/health"), ("GET", "/metrics")):
            status, headers, body = _request(port, method, path)
            assert status == 401
            assert headers["WWW-Authenticate"].startswith("Bearer")
            assert headers["Cache-Control"] == "no-store"
            assert headers["X-Content-Type-Options"] == "nosniff"
            assert json.loads(body)["error"] == "unauthorized"

        for bad_auth in (
            {"Authorization": "Basic dXNlcjpwYXNz"},
            {"Authorization": "Bearer wrong-token"},
            {"Authorization": "Bearer "},
            {"Authorization": "local-secret-token"},
        ):
            status, _, _ = _request(port, "GET", "/health", headers=bad_auth)
            assert status == 401

        status, _, body = _request(port, "GET", "/health", headers=authorized)
        assert status == 200
        assert json.loads(body)["pipeline"] == {"processed": 5}
        status, _, body = _request(port, "GET", "/metrics", headers=authorized)
        assert status == 200
        assert json.loads(body)["status"] == "ok"

        status, headers, body = _request(port, "HEAD", "/health", headers=authorized)
        assert status == 200
        assert body == b""
        assert int(headers["Content-Length"]) > 0

        status, headers, _ = _request(port, "GET", "/unknown", headers=authorized)
        assert status == 404
        status, _, _ = _request(port, "GET", "/unknown")
        assert status == 401

        status, _, _ = _request(port, "POST", "/health", body=b"{}")
        assert status == 401
        status, headers, _ = _request(
            port, "POST", "/health", headers=authorized, body=b"{}"
        )
        assert status == 405
        assert headers["Allow"] == "GET, HEAD"
    finally:
        _stop_server(server, thread)


def _find_openssl() -> str | None:
    found = shutil.which("openssl")
    if found:
        return found
    candidates = [
        Path(os.environ.get("ProgramFiles", r"C:\Program Files")) / "Git" / "usr" / "bin" / "openssl.exe",
        Path(os.environ.get("ProgramFiles(x86)", r"C:\Program Files (x86)")) / "Git" / "usr" / "bin" / "openssl.exe",
    ]
    for candidate in candidates:
        if candidate.is_file():
            return str(candidate)
    return None


def test_health_server_optional_tls_with_user_supplied_certificate(tmp_path):
    openssl = _find_openssl()
    if not openssl:
        pytest.skip("openssl not available to generate a local test certificate")
    cert = tmp_path / "health.crt"
    key = tmp_path / "health.key"
    result = subprocess.run(
        [
            openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(key), "-out", str(cert), "-days", "1",
            "-subj", "/CN=localhost",
            "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1",
            "-addext", "basicConstraints=critical,CA:TRUE",
        ],
        capture_output=True,
        text=True,
        timeout=60,
    )
    assert result.returncode == 0, result.stderr

    module = _load_script("health_server.py")
    context = module.build_ssl_context(cert, key)
    assert isinstance(context, ssl.SSLContext)
    snapshot = {
        "service": "diodeguard",
        "status": "degraded",
        "degraded": True,
        "timestamp": "2026-01-01T00:00:00Z",
        "pipeline": {"processed": 9},
    }
    token = "tls-secret-token"
    server = module.create_server(
        "127.0.0.1", 0, snapshot_loader=lambda: snapshot,
        token=token, ssl_context=context,
    )
    assert server.scheme == "https"
    port = server.server_address[1]
    thread = _start_server(server)
    client_context = ssl.create_default_context(cafile=str(cert))
    try:
        status, headers, body = _request(
            port, "GET", "/health",
            headers={"Authorization": f"Bearer {token}"},
            https=client_context,
        )
        assert status == 200
        assert json.loads(body)["pipeline"] == {"processed": 9}
        assert headers["Cache-Control"] == "no-store"

        status, headers, body = _request(
            port, "GET", "/metrics", https=client_context,
        )
        assert status == 401
        assert headers["WWW-Authenticate"].startswith("Bearer")
        assert json.loads(body)["error"] == "unauthorized"

        # A plain-HTTP client cannot read data from the TLS listener.
        plain = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            with pytest.raises((OSError, http.client.HTTPException)):
                plain.request("GET", "/health")
                plain.getresponse().read()
        finally:
            plain.close()
    finally:
        _stop_server(server, thread)
