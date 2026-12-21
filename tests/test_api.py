from __future__ import annotations

from pathlib import Path
from fastapi.testclient import TestClient

from api.server import create_app


def _make_client(tmp_path: Path) -> TestClient:
    app = create_app()
    app.state.dg.feedback_path = tmp_path / "feedback.jsonl"
    return TestClient(app)


def test_health_and_safety_enforce_loopback_passive_boundary(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    r_h = client.get("/api/health")
    assert r_h.status_code == 200
    h = r_h.json()
    assert h["bind"] == "127.0.0.1"
    assert h["safety"]["passive_only"] is True
    assert h["safety"]["no_decryption"] is True
    assert h["safety"]["no_inline_enforcement"] is True

    r_s = client.get("/api/safety")
    assert r_s.status_code == 200
    s = r_s.json()
    assert s["bind_host"] == "127.0.0.1"
    assert s["payload_bytes_stored"] == 0
    assert s["no_inline_enforcement"] is True


def test_overview_alerts_and_traffic_never_expose_payload_fields(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    ov = client.get("/api/overview").json()
    assert ov["metadata_only"] is True
    assert ov["payload_decrypted"] is False
    assert ov["no_inline_enforcement"] is True
    assert len(ov["threat_cards"]) == 6

    al = client.get("/api/alerts").json()
    assert al["metadata_only"] is True
    assert al["payload_decrypted"] is False
    for a in al["alerts"]:
        for forbidden in ("payload", "raw_payload", "raw_bytes", "hex_dump"):
            assert forbidden not in a

    tr = client.get("/api/traffic", params={"display_filter": "quic"}).json()
    assert tr["metadata_only"] is True
    assert tr["payload_bytes_stored"] == 0
    for p in tr["packets"]:
        for forbidden in ("payload", "raw_payload", "raw_bytes", "hex_dump"):
            assert forbidden not in p


def test_mitigation_pack_is_advisory_only(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    for fmt in ("nftables", "iptables", "suricata", "winfw"):
        r = client.get(f"/api/mitigation/pack/{fmt}")
        assert r.status_code == 200
        assert r.headers["x-diodeguard-advisory-only"] == "true"
        assert r.headers["x-diodeguard-executed"] == "false"
        assert "advisory_only: true" in r.text


def test_triage_persists_locally_without_network_action(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    alerts = client.get("/api/alerts").json()["alerts"]
    if not alerts:
        return
    target_id = alerts[0]["id"]
    r = client.post(
        "/api/triage",
        json={"alert_id": target_id, "label": "acknowledged", "note": "api test"},
    )
    assert r.status_code == 200
    body = r.json()
    assert body["ok"] is True
    assert body["network_action_taken"] is False
    assert (tmp_path / "feedback.jsonl").is_file()

    after = client.get("/api/alerts").json()["alerts"]
    matched = [a for a in after if a["id"] == target_id]
    assert matched and matched[0]["triage_status"] == "acknowledged"


def test_replay_control_and_ml_endpoints(tmp_path: Path) -> None:
    client = _make_client(tmp_path)
    assert client.post("/api/replay/control", json={"action": "reset"}).json()["index"] == 0
    assert client.post("/api/replay/control", json={"action": "step", "step_size": 10}).json()["index"] == 10
    assert client.post("/api/replay/control", json={"action": "finish"}).json()["finished"] is True

    ml = client.get("/api/ml").json()
    assert ml["production_accuracy_claim"] is False
    assert ml["bundle_present"] is True

    bm = client.get("/api/benchmark").json()
    assert bm["production_accuracy_claim"] is False
    assert bm["safety"]["no_inline_enforcement"] is True
